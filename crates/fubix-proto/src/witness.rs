//! An append-only Merkle consistency witness (§13.3, §26.17; RFC 9162 model).
//!
//! # The problem a witness solves, and the one it does not
//!
//! §5.2.3 is the load-bearing correction. A generation counter, a hash chain, and
//! a signed revision give a client three things: optimistic concurrency, rejection
//! of stale writes by an honest server, and detection of gaps *relative to state
//! the client already holds*. None of them lets a client with no prior state
//! distinguish the latest valid Head from an older valid Head, and none of them
//! detects a server that shows Alice history A and Bob history B. Those are the
//! rollback and equivocation attacks, and they are not solved by hashing.
//!
//! A witness solves them by moving the commitment somewhere the server does not
//! control. The witness maintains an append-only log, publishes a signed tree
//! head, and answers two questions:
//!
//! * **inclusion** — "is this commitment in the log at this size?"
//! * **consistency** — "is the log at size *n* an extension of the log at size
//!   *m*, or has something been rewritten?"
//!
//! A server that rolls a Drop back must either produce a commitment the witness
//! never logged, or persuade the witness to break its own consistency. Neither is
//! possible without the witness's cooperation, which is why the witness must be
//! an *independent operator* for the property to mean anything (`A-10`).
//!
//! # The cost
//!
//! §24.10 records the tradeoff and this module inherits it: consistency evidence
//! is a durable, public, timestamped commitment. That is exactly what a user in a
//! deniable posture does not want. A witness is therefore per-Drop and opt-in,
//! and the security-state panel names whether one is active.
//!
//! The log stores only opaque commitments. It never learns a locator, a
//! ciphertext, a reader set, or the relationship between two entries.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, Signature, SigningKey, VerifyingKey, hash};
use crate::labels;
use crate::time::Timestamp;

/// Largest proof length accepted, bounding both work and memory on hostile input.
///
/// A log of `2^64` entries needs at most 64 nodes for inclusion and 64 for
/// consistency; 128 is a comfortable ceiling that no honest proof approaches.
pub const MAX_PROOF_LEN: usize = 128;

/// Maximum number of independently pinned witness operators in one policy.
pub const MAX_WITNESS_KEYS: usize = 8;

/// Read-only proof endpoint for clients that missed multiple log advances.
pub const RANGE_ENDPOINT: &str = "/v10/witness/range";

/// Two previously observed signed log sizes.
#[derive(Debug, Clone, Copy)]
pub struct ConsistencyRange {
    /// Size of the retained log.
    pub old: u64,
    /// Size in the newer signed receipt.
    pub new: u64,
}

impl Encode for ConsistencyRange {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.old);
        map.key(2).uint(self.new);
        map.finish();
    }
}

impl Decode for ConsistencyRange {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let old = map.key(1)?.uint()?;
        let new = map.key(2)?.uint()?;
        map.end()?;
        Ok(Self { old, new })
    }
}

/// Merkle path between two already signed roots.
#[derive(Debug)]
pub struct ConsistencyPath(pub Vec<Digest>);

impl Encode for ConsistencyPath {
    fn encode(&self, writer: &mut Writer) {
        let mut nodes = writer.array(self.0.len());
        for node in &self.0 {
            node.encode(nodes.item());
        }
        nodes.finish();
    }
}

impl Decode for ConsistencyPath {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        Ok(Self(reader.array(MAX_PROOF_LEN)?.collect(Digest::decode)?))
    }
}

/// The hash of a leaf entry.
///
/// Leaves and interior nodes use different domain labels, so a leaf hash can
/// never be reinterpreted as an interior node. That separation is what stops the
/// classic second-preimage attack on unprefixed Merkle trees, where an attacker
/// presents an interior node as if it were a leaf.
pub fn leaf_hash(entry: &[u8]) -> Digest {
    hash::tagged(labels::WITNESS_LEAF, &[entry])
}

/// The hash of an interior node.
pub fn node_hash(left: Digest, right: Digest) -> Digest {
    hash::tagged(labels::WITNESS_NODE, &[left.as_bytes(), right.as_bytes()])
}

/// The root of an empty log.
pub fn empty_root() -> Digest {
    hash::tagged(labels::WITNESS_NODE, &[])
}

/// Request to append one opaque Head manifest commitment to the witness log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubmitRequest {
    /// Generation of the signed aggregate Head manifest.
    pub manifest_generation: u64,
    /// Commitment digest of the signed aggregate Head manifest.
    pub manifest_digest: Digest,
    /// Optional prior tree size pinned by the caller; when present, the witness
    /// returns a consistency proof from `prior_tree_size` to the new tree head.
    pub prior_tree_size: Option<u64>,
}

impl Encode for SubmitRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        map.key(1).uint(self.manifest_generation);
        self.manifest_digest.encode(map.key(2));
        match self.prior_tree_size {
            None => map.key(3).null(),
            Some(size) => {
                map.key(3).uint(size);
            }
        }
        map.finish();
    }
}

impl Decode for SubmitRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let manifest_generation = map.key(1)?.uint()?;
        let manifest_digest = Digest::decode(map.key(2)?)?;
        let prior_tree_size = map.key(3)?.option(Reader::uint)?;
        map.end()?;
        if manifest_generation == 0 {
            return Err(codec::CodecError::Invalid(
                "manifest_generation must be non-zero",
            ));
        }
        Ok(Self {
            manifest_generation,
            manifest_digest,
            prior_tree_size,
        })
    }
}

/// An append-only Merkle log.
#[derive(Debug, Clone, Default)]
pub struct MerkleLog {
    leaves: Vec<Digest>,
}

impl MerkleLog {
    /// Creates an empty log.
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    /// Rebuilds a log from its leaf hashes.
    pub fn from_leaves(leaves: Vec<Digest>) -> Self {
        Self { leaves }
    }

    /// Appends an entry and returns its index.
    pub fn append(&mut self, entry: &[u8]) -> u64 {
        let index = self.leaves.len() as u64;
        self.leaves.push(leaf_hash(entry));
        index
    }

    /// The number of entries.
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// Whether the log is empty.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// The leaf hashes, for persistence.
    pub fn leaves(&self) -> &[Digest] {
        &self.leaves
    }

    /// The Merkle tree head at the current size.
    pub fn root(&self) -> Digest {
        root_of(&self.leaves)
    }

    /// The Merkle tree head at a historical size.
    pub fn root_at(&self, size: u64) -> Option<Digest> {
        let size = usize::try_from(size).ok()?;
        self.leaves.get(..size).map(root_of)
    }

    /// An inclusion proof for the leaf at `index`, against the current size.
    pub fn inclusion_proof(&self, index: u64) -> Option<Vec<Digest>> {
        let index = usize::try_from(index).ok()?;
        (index < self.leaves.len()).then(|| path(index, &self.leaves))
    }

    /// A consistency proof from `old_size` to the current size.
    pub fn consistency_proof(&self, old_size: u64) -> Option<Vec<Digest>> {
        let old = usize::try_from(old_size).ok()?;
        if old > self.leaves.len() {
            return None;
        }
        if old == 0 {
            return Some(Vec::new());
        }
        Some(subproof(old, &self.leaves, true))
    }

    /// Signs the current tree head.
    pub fn sign(&self, key: &SigningKey, signed_at: Timestamp) -> SignedTreeHead {
        let tree_size = self.len();
        let root = self.root();
        let witness = key.verifying_key();
        let signature = key.sign(
            labels::WITNESS_TREE_HEAD,
            &SignedTreeHead::signing_bytes(witness, tree_size, root, signed_at),
        );
        SignedTreeHead {
            witness,
            tree_size,
            root,
            signed_at,
            signature,
        }
    }
}

/// `MTH(D[n])` from RFC 6962 §2.1.
fn root_of(leaves: &[Digest]) -> Digest {
    match leaves {
        [] => empty_root(),
        [single] => *single,
        _ => {
            let split = split_point(leaves.len());
            let (left, right) = leaves.split_at(split);
            node_hash(root_of(left), root_of(right))
        }
    }
}

/// The largest power of two strictly less than `n`, for `n > 1`.
const fn split_point(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// `PATH(m, D[n])` from RFC 6962 §2.1.1.
fn path(index: usize, leaves: &[Digest]) -> Vec<Digest> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let split = split_point(leaves.len());
    let (left, right) = leaves.split_at(split);
    if index < split {
        let mut proof = path(index, left);
        proof.push(root_of(right));
        proof
    } else {
        let mut proof = path(index - split, right);
        proof.push(root_of(left));
        proof
    }
}

/// `SUBPROOF(m, D[n], b)` from RFC 6962 §2.1.2.
fn subproof(m: usize, leaves: &[Digest], b: bool) -> Vec<Digest> {
    if m == leaves.len() {
        return if b { Vec::new() } else { vec![root_of(leaves)] };
    }
    let split = split_point(leaves.len());
    let (left, right) = leaves.split_at(split);
    if m <= split {
        let mut proof = subproof(m, left, b);
        proof.push(root_of(right));
        proof
    } else {
        let mut proof = subproof(m - split, right, false);
        proof.push(root_of(left));
        proof
    }
}

/// Verifies an inclusion proof without access to the log (RFC 6962 §2.1.1).
pub fn verify_inclusion(
    leaf: Digest,
    index: u64,
    tree_size: u64,
    proof: &[Digest],
    root: Digest,
) -> bool {
    if index >= tree_size || proof.len() > MAX_PROOF_LEN {
        return false;
    }
    let mut node_index = index;
    let mut last_index = tree_size.saturating_sub(1);
    let mut computed = leaf;
    for sibling in proof {
        if last_index == 0 {
            return false;
        }
        if node_index & 1 == 1 || node_index == last_index {
            computed = node_hash(*sibling, computed);
            while node_index != 0 && node_index & 1 == 0 {
                node_index >>= 1;
                last_index >>= 1;
            }
        } else {
            computed = node_hash(computed, *sibling);
        }
        node_index >>= 1;
        last_index >>= 1;
    }
    last_index == 0 && computed == root
}

/// Verifies a consistency proof without access to the log (RFC 6962 §2.1.2).
pub fn verify_consistency(
    old_size: u64,
    old_root: Digest,
    new_size: u64,
    new_root: Digest,
    proof: &[Digest],
) -> bool {
    if old_size > new_size || proof.len() > MAX_PROOF_LEN {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if old_size == 0 {
        return proof.is_empty();
    }

    let mut node = old_size - 1;
    let mut last = new_size - 1;
    while node & 1 == 1 {
        node >>= 1;
        last >>= 1;
    }

    let mut cursor = proof.iter();
    let (mut old_computed, mut new_computed) = if node == 0 {
        (old_root, old_root)
    } else {
        match cursor.next() {
            Some(first) => (*first, *first),
            None => return false,
        }
    };

    while node != 0 {
        let Some(sibling) = cursor.next() else {
            return false;
        };
        if node & 1 == 1 || node == last {
            old_computed = node_hash(*sibling, old_computed);
            new_computed = node_hash(*sibling, new_computed);
            while node != 0 && node & 1 == 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            new_computed = node_hash(new_computed, *sibling);
        }
        node >>= 1;
        last >>= 1;
    }

    while last != 0 {
        let Some(sibling) = cursor.next() else {
            return false;
        };
        new_computed = node_hash(new_computed, *sibling);
        last >>= 1;
    }

    cursor.next().is_none() && old_computed == old_root && new_computed == new_root
}

/// A witness's signed commitment to its log at one size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTreeHead {
    /// The witness's public key.
    pub witness: VerifyingKey,
    /// The log size this head commits to.
    pub tree_size: u64,
    /// The Merkle root at that size.
    pub root: Digest,
    /// The witness's own clock at signing.
    pub signed_at: Timestamp,
    /// The signature.
    pub signature: Signature,
}

impl SignedTreeHead {
    /// The bytes a witness signs.
    pub fn signing_bytes(
        witness: VerifyingKey,
        tree_size: u64,
        root: Digest,
        signed_at: Timestamp,
    ) -> Vec<u8> {
        let mut writer = Writer::with_capacity(128);
        let mut map = writer.map(4);
        witness.encode(map.key(1));
        map.key(2).uint(tree_size);
        root.encode(map.key(3));
        signed_at.encode(map.key(4));
        map.finish();
        writer.into_vec()
    }

    /// Verifies the witness's signature.
    pub fn verify(&self) -> bool {
        self.witness
            .verify(
                labels::WITNESS_TREE_HEAD,
                &Self::signing_bytes(self.witness, self.tree_size, self.root, self.signed_at),
                &self.signature,
            )
            .is_ok()
    }
}

impl Encode for SignedTreeHead {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(5);
        self.witness.encode(map.key(1));
        map.key(2).uint(self.tree_size);
        self.root.encode(map.key(3));
        self.signed_at.encode(map.key(4));
        self.signature.encode(map.key(5));
        map.finish();
    }
}

impl Decode for SignedTreeHead {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let witness = VerifyingKey::decode(map.key(1)?)?;
        let tree_size = map.key(2)?.uint()?;
        let root = Digest::decode(map.key(3)?)?;
        let signed_at = Timestamp::decode(map.key(4)?)?;
        let signature = Signature::decode(map.key(5)?)?;
        map.end()?;
        Ok(Self {
            witness,
            tree_size,
            root,
            signed_at,
            signature,
        })
    }
}

/// A bounded, out-of-band set of witness trust roots and its required quorum.
///
/// Constructing this policy does not make its keys independent. Hardened clients
/// must obtain it from a signed native release or user-verified configuration,
/// never from the storage/application origin they are trying to distrust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessPolicy {
    pinned: Vec<VerifyingKey>,
    quorum: u8,
}

impl WitnessPolicy {
    /// Builds a canonical pin set. Duplicate keys, an empty set, or an
    /// impossible quorum are rejected.
    pub fn new(mut pinned: Vec<VerifyingKey>, quorum: u8) -> codec::Result<Self> {
        pinned.sort_unstable_by_key(|key| key.to_bytes());
        if pinned.is_empty()
            || pinned.len() > MAX_WITNESS_KEYS
            || pinned.windows(2).any(|pair| pair[0] == pair[1])
            || quorum == 0
            || usize::from(quorum) > pinned.len()
        {
            return Err(codec::CodecError::Invalid("invalid witness quorum policy"));
        }
        Ok(Self { pinned, quorum })
    }

    /// Builds the hardened profile, which always requires at least two distinct
    /// operators and at least two agreeing receipts.
    pub fn hardened(pinned: Vec<VerifyingKey>, quorum: u8) -> codec::Result<Self> {
        let policy = Self::new(pinned, quorum)?;
        if policy.pinned.len() < 2 || policy.quorum < 2 {
            return Err(codec::CodecError::Invalid(
                "hardened witness policy requires two independent pins",
            ));
        }
        Ok(policy)
    }

    /// Canonically ordered trust roots.
    pub fn pinned(&self) -> &[VerifyingKey] {
        &self.pinned
    }

    /// Number of agreeing receipts required for acceptance.
    pub const fn quorum(&self) -> u8 {
        self.quorum
    }

    /// Verifies receipts for one exact aggregate manifest, including continuity
    /// from any locally pinned tree roots supplied by the caller.
    pub fn verify(
        &self,
        receipts: &[crate::objects::WitnessCheckpoint],
        manifest_generation: u64,
        manifest_digest: Digest,
        prior_roots: &[SignedTreeHead],
    ) -> WitnessQuorum {
        let present = self
            .pinned
            .iter()
            .filter(|pin| {
                receipts
                    .iter()
                    .any(|receipt| receipt.tree_head.witness == **pin)
            })
            .count();
        let verified = self
            .pinned
            .iter()
            .filter(|pin| {
                let prior = prior_roots.iter().find(|root| root.witness == **pin);
                receipts
                    .iter()
                    .filter(|receipt| receipt.tree_head.witness == **pin)
                    .any(|receipt| {
                        receipt.verify_for(manifest_generation, manifest_digest, **pin, prior)
                    })
            })
            .count();
        WitnessQuorum {
            present: u8::try_from(present).unwrap_or(u8::MAX),
            verified: u8::try_from(verified).unwrap_or(u8::MAX),
            required: self.quorum,
            total_pins: u8::try_from(self.pinned.len()).unwrap_or(u8::MAX),
        }
    }
}

impl Encode for WitnessPolicy {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        let mut pins = map.key(1).array(self.pinned.len());
        for pin in &self.pinned {
            pin.encode(pins.item());
        }
        pins.finish();
        map.key(2).uint(u64::from(self.quorum));
        map.finish();
    }
}

impl Decode for WitnessPolicy {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let pinned = map
            .key(1)?
            .array(MAX_WITNESS_KEYS)?
            .collect(VerifyingKey::decode)?;
        let quorum = map.key(2)?.u8()?;
        map.end()?;
        if pinned
            .windows(2)
            .any(|pair| pair[0].to_bytes() >= pair[1].to_bytes())
        {
            return Err(codec::CodecError::Invalid(
                "witness policy pins must be strictly sorted and unique",
            ));
        }
        Self::new(pinned, quorum)
    }
}

/// Result of validating one exact manifest against a witness policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessQuorum {
    /// Number of distinct pinned operators that supplied any receipt. A
    /// present receipt may still be stale, contradictory, or invalid.
    pub present: u8,
    /// Number of distinct pinned operators whose receipt verified.
    pub verified: u8,
    /// Required number of receipts.
    pub required: u8,
    /// Number of configured trust roots.
    pub total_pins: u8,
}

impl WitnessQuorum {
    /// Whether the configured threshold was met.
    pub const fn accepted(self) -> bool {
        self.verified >= self.required
    }

    /// Whether too few pinned operators responded to make the threshold.
    pub const fn outage(self) -> bool {
        self.present < self.required
    }

    /// Whether enough operators responded, but too few agreed on an authentic
    /// receipt for the exact manifest and its pinned history.
    pub const fn disagreement(self) -> bool {
        self.present >= self.required && self.verified < self.required
    }
}

/// Old-key/new-key cross-signature for a witness trust-root rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessKeyRotation {
    /// Currently pinned key.
    pub old_key: VerifyingKey,
    /// Replacement key.
    pub new_key: VerifyingKey,
    /// Strictly increasing operator rotation sequence.
    pub sequence: u64,
    /// Earliest release time at which the rotation may be applied.
    pub not_before: Timestamp,
    /// Digest of the separately authenticated canonical release manifest that
    /// authorizes this rotation.
    pub release_manifest: Digest,
    /// Signature by the old key.
    pub old_signature: Signature,
    /// Proof of possession and acceptance by the new key.
    pub new_signature: Signature,
}

impl WitnessKeyRotation {
    fn signing_bytes(
        old_key: VerifyingKey,
        new_key: VerifyingKey,
        sequence: u64,
        not_before: Timestamp,
        release_manifest: Digest,
    ) -> Vec<u8> {
        let mut writer = Writer::with_capacity(160);
        let mut map = writer.map(5);
        old_key.encode(map.key(1));
        new_key.encode(map.key(2));
        map.key(3).uint(sequence);
        not_before.encode(map.key(4));
        release_manifest.encode(map.key(5));
        map.finish();
        writer.into_vec()
    }

    /// Creates a cross-signed rotation certificate.
    pub fn issue(
        old_key: &SigningKey,
        new_key: &SigningKey,
        sequence: u64,
        not_before: Timestamp,
        release_manifest: Digest,
    ) -> Self {
        let old_public = old_key.verifying_key();
        let new_public = new_key.verifying_key();
        let bytes = Self::signing_bytes(
            old_public,
            new_public,
            sequence,
            not_before,
            release_manifest,
        );
        Self {
            old_key: old_public,
            new_key: new_public,
            sequence,
            not_before,
            release_manifest,
            old_signature: old_key.sign(labels::WITNESS_KEY_ROTATION, &bytes),
            new_signature: new_key.sign(labels::WITNESS_KEY_ROTATION, &bytes),
        }
    }

    /// Verifies pin continuity, monotonic sequence, release authorization, both
    /// signatures, and the activation time.
    pub fn verify(
        &self,
        pinned_old: VerifyingKey,
        prior_sequence: u64,
        trusted_release_manifest: Digest,
        now: Timestamp,
    ) -> bool {
        let bytes = Self::signing_bytes(
            self.old_key,
            self.new_key,
            self.sequence,
            self.not_before,
            self.release_manifest,
        );
        self.old_key == pinned_old
            && self.old_key != self.new_key
            && self.sequence > prior_sequence
            && self.release_manifest == trusted_release_manifest
            && now >= self.not_before
            && self
                .old_key
                .verify(labels::WITNESS_KEY_ROTATION, &bytes, &self.old_signature)
                .is_ok()
            && self
                .new_key
                .verify(labels::WITNESS_KEY_ROTATION, &bytes, &self.new_signature)
                .is_ok()
    }
}

impl Encode for WitnessKeyRotation {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(7);
        self.old_key.encode(map.key(1));
        self.new_key.encode(map.key(2));
        map.key(3).uint(self.sequence);
        self.not_before.encode(map.key(4));
        self.release_manifest.encode(map.key(5));
        self.old_signature.encode(map.key(6));
        self.new_signature.encode(map.key(7));
        map.finish();
    }
}

impl Decode for WitnessKeyRotation {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let value = Self {
            old_key: VerifyingKey::decode(map.key(1)?)?,
            new_key: VerifyingKey::decode(map.key(2)?)?,
            sequence: map.key(3)?.uint()?,
            not_before: Timestamp::decode(map.key(4)?)?,
            release_manifest: Digest::decode(map.key(5)?)?,
            old_signature: Signature::decode(map.key(6)?)?,
            new_signature: Signature::decode(map.key(7)?)?,
        };
        map.end()?;
        Ok(value)
    }
}

/// Result of comparing signed roots exchanged through gossip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipComparison {
    /// Both roots and the supplied consistency path agree.
    Consistent,
    /// The same witness signed incompatible log histories.
    Equivocation,
    /// The roots belong to different operators and cannot be compared directly.
    DifferentWitness,
    /// At least one tree-head signature is invalid.
    InvalidSignature,
}

/// Compares two gossiped roots and detects a same-key split view.
pub fn compare_gossip(
    first: &SignedTreeHead,
    second: &SignedTreeHead,
    consistency_proof: &[Digest],
) -> GossipComparison {
    if !first.verify() || !second.verify() {
        return GossipComparison::InvalidSignature;
    }
    if first.witness != second.witness {
        return GossipComparison::DifferentWitness;
    }
    let (old, new) = if first.tree_size <= second.tree_size {
        (first, second)
    } else {
        (second, first)
    };
    if verify_consistency(
        old.tree_size,
        old.root,
        new.tree_size,
        new.root,
        consistency_proof,
    ) {
        GossipComparison::Consistent
    } else {
        GossipComparison::Equivocation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;
    use crate::objects::WitnessCheckpoint;

    fn log_of(count: u64) -> MerkleLog {
        let mut log = MerkleLog::new();
        for index in 0..count {
            log.append(&index.to_be_bytes());
        }
        log
    }

    #[test]
    fn leaves_and_nodes_are_domain_separated() {
        let leaf = leaf_hash(b"x");
        assert_ne!(leaf, node_hash(Digest::default(), Digest::default()));
        assert_ne!(empty_root(), leaf_hash(b""));
    }

    #[test]
    fn a_single_entry_log_roots_at_its_leaf() {
        let mut log = MerkleLog::new();
        log.append(b"only");
        assert_eq!(log.root(), leaf_hash(b"only"));
        assert_eq!(log.len(), 1);
    }

    #[test]
    fn inclusion_proofs_verify_for_every_entry_of_every_size() {
        for size in 1..=33u64 {
            let log = log_of(size);
            let root = log.root();
            for index in 0..size {
                let proof = log.inclusion_proof(index).unwrap();
                assert!(
                    verify_inclusion(leaf_hash(&index.to_be_bytes()), index, size, &proof, root),
                    "size {size}, index {index}"
                );
            }
        }
    }

    #[test]
    fn an_inclusion_proof_does_not_verify_for_a_different_entry() {
        let log = log_of(16);
        let root = log.root();
        let proof = log.inclusion_proof(5).unwrap();
        assert!(!verify_inclusion(leaf_hash(b"forged"), 5, 16, &proof, root));
        assert!(!verify_inclusion(
            leaf_hash(&5u64.to_be_bytes()),
            6,
            16,
            &proof,
            root
        ));
        assert!(!verify_inclusion(
            leaf_hash(&5u64.to_be_bytes()),
            5,
            16,
            &proof,
            Digest::from_bytes([9; 32])
        ));
    }

    #[test]
    fn a_truncated_or_extended_proof_is_rejected() {
        let log = log_of(16);
        let root = log.root();
        let proof = log.inclusion_proof(5).unwrap();
        let leaf = leaf_hash(&5u64.to_be_bytes());
        assert!(!verify_inclusion(
            leaf,
            5,
            16,
            &proof[..proof.len() - 1],
            root
        ));
        let mut extended = proof.clone();
        extended.push(Digest::from_bytes([1; 32]));
        assert!(!verify_inclusion(leaf, 5, 16, &extended, root));
    }

    #[test]
    fn consistency_proofs_verify_for_every_pair_of_sizes() {
        for new_size in 1..=33u64 {
            let new_log = log_of(new_size);
            let new_root = new_log.root();
            for old_size in 0..=new_size {
                let old_root = log_of(old_size).root();
                let proof = new_log.consistency_proof(old_size).unwrap();
                assert!(
                    verify_consistency(old_size, old_root, new_size, new_root, &proof),
                    "{old_size} -> {new_size}"
                );
            }
        }
    }

    /// A rewritten log must fail consistency: this is the rollback detector.
    #[test]
    fn a_rewritten_history_fails_consistency() {
        let mut honest = MerkleLog::new();
        for index in 0..8u64 {
            honest.append(&index.to_be_bytes());
        }
        let old_root = honest.root_at(5).unwrap();

        // The server rewrites entry 3 and continues.
        let mut rewritten = MerkleLog::new();
        for index in 0..8u64 {
            if index == 3 {
                rewritten.append(b"tampered");
            } else {
                rewritten.append(&index.to_be_bytes());
            }
        }
        let proof = rewritten.consistency_proof(5).unwrap();
        assert!(!verify_consistency(
            5,
            old_root,
            8,
            rewritten.root(),
            &proof
        ));
    }

    /// A shrinking log must fail too: that is the rollback itself.
    #[test]
    fn a_shrinking_log_is_rejected() {
        let log = log_of(8);
        assert!(log.consistency_proof(9).is_none());
        assert!(!verify_consistency(8, log.root(), 5, log_of(5).root(), &[]));
    }

    #[test]
    fn a_forged_consistency_proof_is_rejected() {
        let log = log_of(16);
        let old_root = log.root_at(6).unwrap();
        let mut proof = log.consistency_proof(6).unwrap();
        proof[0] = Digest::from_bytes([7; 32]);
        assert!(!verify_consistency(6, old_root, 16, log.root(), &proof));

        let honest = log.consistency_proof(6).unwrap();
        assert!(!verify_consistency(
            6,
            Digest::from_bytes([1; 32]),
            16,
            log.root(),
            &honest
        ));
        assert!(!verify_consistency(
            6,
            old_root,
            16,
            Digest::from_bytes([1; 32]),
            &honest
        ));
    }

    #[test]
    fn oversized_proofs_are_refused_before_any_hashing() {
        let oversized = vec![Digest::default(); MAX_PROOF_LEN + 1];
        assert!(!verify_inclusion(
            Digest::default(),
            0,
            1,
            &oversized,
            Digest::default()
        ));
        assert!(!verify_consistency(
            1,
            Digest::default(),
            2,
            Digest::default(),
            &oversized
        ));
    }

    #[test]
    fn signed_tree_heads_verify_and_round_trip() {
        let key = SigningKey::from_seed(&SymmetricKey::new([3; 32]));
        let log = log_of(11);
        let head = log.sign(&key, Timestamp::from_secs(1_700_000_000));
        assert!(head.verify());
        assert_eq!(head.tree_size, 11);
        assert_eq!(head.root, log.root());
        assert_eq!(
            SignedTreeHead::from_canonical(&head.to_canonical()).unwrap(),
            head
        );

        let mut tampered = head;
        tampered.root = Digest::from_bytes([1; 32]);
        assert!(!tampered.verify());
    }

    #[test]
    fn historical_roots_match_a_freshly_built_log() {
        let log = log_of(20);
        for size in 0..=20u64 {
            assert_eq!(log.root_at(size), Some(log_of(size).root()), "size {size}");
        }
        assert_eq!(log.root_at(21), None);
    }

    #[test]
    fn the_split_point_is_the_largest_power_of_two_below_n() {
        assert_eq!(split_point(2), 1);
        assert_eq!(split_point(3), 2);
        assert_eq!(split_point(4), 2);
        assert_eq!(split_point(5), 4);
        assert_eq!(split_point(8), 4);
        assert_eq!(split_point(9), 8);
    }

    fn receipt(signer: &SigningKey, generation: u64, manifest: Digest) -> WitnessCheckpoint {
        let mut log = MerkleLog::new();
        log.append(&WitnessCheckpoint::leaf_bytes(generation, manifest));
        WitnessCheckpoint {
            manifest_generation: generation,
            manifest_digest: manifest,
            leaf_index: 0,
            tree_head: log.sign(signer, Timestamp::from_secs(1_700_000_000)),
            inclusion_proof: log.inclusion_proof(0).unwrap(),
            consistency_proof: Vec::new(),
        }
    }

    #[test]
    fn hardened_policy_requires_distinct_multi_operator_quorum() {
        let first = SigningKey::from_seed(&SymmetricKey::new([11; 32]));
        let second = SigningKey::from_seed(&SymmetricKey::new([12; 32]));
        let third = SigningKey::from_seed(&SymmetricKey::new([13; 32]));
        let generation = 9;
        let manifest = Digest::from_bytes([0xA4; 32]);
        let policy = WitnessPolicy::hardened(
            vec![
                first.verifying_key(),
                second.verifying_key(),
                third.verifying_key(),
            ],
            2,
        )
        .unwrap();

        let one = vec![receipt(&first, generation, manifest)];
        let outage = policy.verify(&one, generation, manifest, &[]);
        assert!(!outage.accepted());
        assert!(outage.outage());
        assert!(!outage.disagreement());
        let two = vec![
            receipt(&first, generation, manifest),
            receipt(&second, generation, manifest),
        ];
        let quorum = policy.verify(&two, generation, manifest, &[]);
        assert!(quorum.accepted());
        assert!(!quorum.outage());
        assert!(!quorum.disagreement());
        assert_eq!(quorum.present, 2);
        assert_eq!(quorum.verified, 2);
        let disagreement = policy.verify(&two, generation, Digest::from_bytes([0xA5; 32]), &[]);
        assert!(!disagreement.accepted());
        assert!(!disagreement.outage());
        assert!(disagreement.disagreement());
        assert_eq!(disagreement.present, 2);
        assert_eq!(disagreement.verified, 0);

        assert!(WitnessPolicy::hardened(vec![first.verifying_key()], 1).is_err());
        assert!(
            WitnessPolicy::new(vec![first.verifying_key(), first.verifying_key()], 1,).is_err()
        );
    }

    #[test]
    fn witness_rotation_requires_both_keys_and_a_trusted_release() {
        let old = SigningKey::from_seed(&SymmetricKey::new([21; 32]));
        let new = SigningKey::from_seed(&SymmetricKey::new([22; 32]));
        let release = Digest::from_bytes([0xB4; 32]);
        let activation = Timestamp::from_secs(1_700_000_000);
        let rotation = WitnessKeyRotation::issue(&old, &new, 4, activation, release);
        assert!(rotation.verify(old.verifying_key(), 3, release, activation));
        assert!(!rotation.verify(old.verifying_key(), 4, release, activation,));
        assert!(!rotation.verify(
            old.verifying_key(),
            3,
            Digest::from_bytes([0xB5; 32]),
            activation,
        ));

        let mut forged = rotation;
        forged.new_key = old.verifying_key();
        assert!(!forged.verify(old.verifying_key(), 3, release, activation));
    }

    #[test]
    fn gossiped_same_key_split_roots_are_detected() {
        let signer = SigningKey::from_seed(&SymmetricKey::new([31; 32]));
        let old_log = log_of(4);
        let old = old_log.sign(&signer, Timestamp::from_secs(10));
        let new_log = log_of(8);
        let new = new_log.sign(&signer, Timestamp::from_secs(20));
        let proof = new_log.consistency_proof(4).unwrap();
        assert_eq!(
            compare_gossip(&old, &new, &proof),
            GossipComparison::Consistent
        );

        let mut split_log = log_of(3);
        split_log.append(b"different fourth leaf");
        let split = split_log.sign(&signer, Timestamp::from_secs(20));
        assert_eq!(
            compare_gossip(&old, &split, &[]),
            GossipComparison::Equivocation
        );
    }
}
