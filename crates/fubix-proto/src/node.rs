//! Independently verifiable storage-node evidence. Keys come from a pinned,
//! ordered membership, never from the message carrying a signature.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, Signature, SigningKey, VerifyingKey, hash};

const SIGNATURE_DOMAIN: &[u8] = b"fubix/node-evidence/v1";
const MEMBERSHIP_DOMAIN: &[u8] = b"fubix/node-membership/v1";

/// Commitment signed by an anchor node after terminal accounting. This attests
/// to the node's protocol result, including logical deletion counts; it does
/// not measure copies on backup media or physical remanence.
pub fn terminal_receipt_binding(receipt: &crate::wire::DestructiveReceipt) -> Digest {
    hash::tagged(b"fubix/node-terminal/v1", &[&receipt.to_canonical()])
}

/// A terminal result with transferable node provenance. Verification still
/// requires public keys pinned independently of this envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDestructiveReceipt {
    /// Exact request-bound semantic result.
    pub receipt: crate::wire::DestructiveReceipt,
    /// Anchor-node signature covering every result field.
    pub evidence: NodeEvidence,
}

impl SignedDestructiveReceipt {
    /// Checks terminal accounting, the locator's owner, and pinned node identity.
    pub fn verify(&self, keys: &[VerifyingKey]) -> bool {
        if keys.is_empty() || !self.receipt.accounting_valid() {
            return false;
        }
        let bytes = self.receipt.locator.to_bytes();
        let signer =
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) & keys.len().saturating_sub(1);
        self.evidence.verify(
            keys,
            signer,
            EvidenceKind::Terminal,
            terminal_receipt_binding(&self.receipt),
        )
    }
}

impl Encode for SignedDestructiveReceipt {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.receipt.encode(map.key(1));
        self.evidence.encode(map.key(2));
        map.finish();
    }
}

impl Decode for SignedDestructiveReceipt {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let receipt = crate::wire::DestructiveReceipt::decode(map.key(1)?)?;
        let evidence = NodeEvidence::decode(map.key(2)?)?;
        map.end()?;
        Ok(Self { receipt, evidence })
    }
}

/// Meaning of one node statement. Separate tags prevent cross-phase replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EvidenceKind {
    /// Anchor authorization of an exact bounded target batch.
    Authorization = 1,
    /// Target dispositions, released only after their durable commit.
    Disposition = 2,
    /// Anchor completion of the complete operation inventory.
    Terminal = 3,
    /// Target's durable acceptance of terminal evidence.
    TerminalAck = 4,
}

/// A signature over a phase, membership, signer, exact statement commitment and
/// result counts. The binding's schema is specified by the storage protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEvidence {
    /// Statement phase.
    pub kind: EvidenceKind,
    /// Ordered public-key membership commitment; also acts as the key epoch.
    pub membership: Digest,
    /// Signer's position in that pinned membership.
    pub signer: u16,
    /// Commitment to the operation and exact phase-specific data.
    pub binding: Digest,
    /// Number of durably removed targets (zero outside disposition statements).
    pub removed_count: u32,
    /// Number of durably absent targets (zero outside disposition statements).
    pub missing_count: u32,
    /// Ed25519 signature using a distinct node-evidence domain.
    pub signature: Signature,
}

/// Commits the ordering and complete membership. Duplicate identities are
/// refused by `verify`, even if their aggregate commitment is correct.
pub fn membership_commitment(keys: &[VerifyingKey]) -> Digest {
    let mut writer = Writer::new();
    let mut array = writer.array(keys.len());
    for key in keys {
        key.encode(array.item());
    }
    array.finish();
    hash::tagged(MEMBERSHIP_DOMAIN, &[&writer.into_vec()])
}

impl NodeEvidence {
    fn body(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        let mut map = writer.map(7);
        map.key(1).uint(1);
        map.key(2).uint(self.kind as u64);
        self.membership.encode(map.key(3));
        map.key(4).uint(u64::from(self.signer));
        self.binding.encode(map.key(5));
        map.key(6).uint(u64::from(self.removed_count));
        map.key(7).uint(u64::from(self.missing_count));
        map.finish();
        writer.into_vec()
    }

    /// Signs a statement using a node's separately provisioned key.
    pub fn sign(
        kind: EvidenceKind,
        membership: Digest,
        signer: u16,
        binding: Digest,
        counts: (u32, u32),
        key: &SigningKey,
    ) -> Self {
        let mut evidence = Self {
            kind,
            membership,
            signer,
            binding,
            removed_count: counts.0,
            missing_count: counts.1,
            signature: Signature::from_bytes([0; 64]),
        };
        evidence.signature = key.sign(SIGNATURE_DOMAIN, &evidence.body());
        evidence
    }

    /// Verifies all caller-supplied expectations against pinned membership.
    pub fn verify(
        &self,
        keys: &[VerifyingKey],
        signer: usize,
        kind: EvidenceKind,
        binding: Digest,
    ) -> bool {
        if keys.is_empty()
            || keys.len() > 1024
            || !keys.len().is_power_of_two()
            || keys.iter().collect::<std::collections::BTreeSet<_>>().len() != keys.len()
            || self.signer as usize != signer
            || self.kind != kind
            || self.binding != binding
            || self.membership != membership_commitment(keys)
            || (kind != EvidenceKind::Disposition
                && (self.removed_count != 0 || self.missing_count != 0))
        {
            return false;
        }
        keys.get(signer).is_some_and(|key| {
            key.verify(SIGNATURE_DOMAIN, &self.body(), &self.signature)
                .is_ok()
        })
    }
}

impl Encode for NodeEvidence {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).bytes(&self.body());
        self.signature.encode(map.key(2));
        map.finish();
    }
}

impl Decode for NodeEvidence {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut envelope = reader.map()?;
        let bytes = envelope.key(1)?.bytes_max(256)?;
        let mut reader = Reader::new(bytes);
        let mut body = reader.map()?;
        if body.key(1)?.uint()? != 1 {
            return Err(codec::CodecError::Invalid("node evidence version"));
        }
        let kind = match body.key(2)?.uint()? {
            1 => EvidenceKind::Authorization,
            2 => EvidenceKind::Disposition,
            3 => EvidenceKind::Terminal,
            4 => EvidenceKind::TerminalAck,
            _ => return Err(codec::CodecError::Invalid("node evidence kind")),
        };
        let membership = Digest::decode(body.key(3)?)?;
        let signer = u16::try_from(body.key(4)?.uint()?)
            .map_err(|_| codec::CodecError::Invalid("node index"))?;
        let binding = Digest::decode(body.key(5)?)?;
        let removed_count = body.key(6)?.u32()?;
        let missing_count = body.key(7)?.u32()?;
        body.end()?;
        reader.finish()?;
        let signature = Signature::decode(envelope.key(2)?)?;
        envelope.end()?;
        Ok(Self {
            kind,
            membership,
            signer,
            binding,
            removed_count,
            missing_count,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;

    #[test]
    fn signed_node_evidence_binds_every_field_and_pinned_identity() {
        let key = SigningKey::from_seed(&SymmetricKey::new([71; 32]));
        let other = SigningKey::from_seed(&SymmetricKey::new([72; 32]));
        let keys = [key.verifying_key(), other.verifying_key()];
        let binding = hash::tagged(b"test", &[b"exact operation and batch"]);
        let proof = NodeEvidence::sign(
            EvidenceKind::Disposition,
            membership_commitment(&keys),
            0,
            binding,
            (2, 1),
            &key,
        );
        assert!(proof.verify(&keys, 0, EvidenceKind::Disposition, binding));
        assert_eq!(
            NodeEvidence::from_canonical(&proof.to_canonical()).unwrap(),
            proof
        );
        for offset in 0..proof.to_canonical().len() {
            let mut bytes = proof.to_canonical();
            bytes[offset] ^= 1;
            if let Ok(changed) = NodeEvidence::from_canonical(&bytes) {
                assert!(!changed.verify(&keys, 0, EvidenceKind::Disposition, binding));
            }
        }
        assert!(!proof.verify(
            &[other.verifying_key(), key.verifying_key()],
            0,
            EvidenceKind::Disposition,
            binding
        ));
        assert!(!proof.verify(&keys, 1, EvidenceKind::Disposition, binding));
        assert!(!proof.verify(&keys, 0, EvidenceKind::Terminal, binding));
        assert!(!proof.verify(
            &keys,
            0,
            EvidenceKind::Disposition,
            hash::tagged(b"test", &[b"other batch"])
        ));
        assert!(!proof.verify(
            &[key.verifying_key(), key.verifying_key()],
            0,
            EvidenceKind::Disposition,
            binding
        ));
    }
}
