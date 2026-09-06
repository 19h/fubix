//! Pinned shard identities and authenticated destructive-operation boundaries.
use std::sync::{Arc, OnceLock};

use fubix_proto::codec::{Decode, Encode, Writer};
use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey, VerifyingKey, hash};
use fubix_proto::ids::Locator;
use fubix_proto::node::{EvidenceKind, NodeEvidence, membership_commitment};
use fubix_proto::wire::{DestructiveReceipt, MAX_PURGE_TARGETS, purge_target_set_hash};
use redb::{ReadableTable as _, TableDefinition, WriteTransaction};

use crate::engine::{PURGE_TERMINAL_EVIDENCE, PurgeExecution, PurgeTargetReport};
use crate::error::{Result, StoreError};

const IDENTITY: TableDefinition<'static, u8, &[u8]> = TableDefinition::new("node_identity_v1");
const TERMINAL: TableDefinition<'static, &[u8; 52], &[u8]> =
    TableDefinition::new("node_terminal_v1");
// Exact pre-upgrade bytes retain their explicit same-service provenance. New
// or modified unsigned evidence never gains this exception.
const LEGACY: TableDefinition<'static, &[u8; 52], &[u8]> =
    TableDefinition::new("node_legacy_terminal_v1");

fn corrupt() -> StoreError {
    StoreError::Corrupt {
        context: "node identity or signed evidence mismatch",
    }
}

#[derive(Debug)]
pub(crate) struct NodeSigner {
    pub(crate) index: usize,
    key: SigningKey,
    peers: OnceLock<Arc<[VerifyingKey]>>,
}

impl NodeSigner {
    pub(crate) fn open(txn: &WriteTransaction, index: usize) -> Result<Self> {
        let mut table = txn.open_table(IDENTITY)?;
        if let Some(marker) = table.get(2)?
            && (marker.value() != [1] || table.get(1)?.is_none())
        {
            return Err(corrupt());
        }
        let seed = table
            .get(0)?
            .map(|v| SymmetricKey::from_slice(v.value()).ok_or_else(corrupt))
            .transpose()?;
        let seed = if let Some(seed) = seed {
            seed
        } else {
            if table.get(1)?.is_some() {
                return Err(corrupt());
            }
            let seed = SymmetricKey::random().map_err(StoreError::engine)?;
            table.insert(0, seed.expose().as_slice())?;
            seed
        };
        Ok(Self {
            index,
            key: SigningKey::from_seed(&seed),
            peers: OnceLock::new(),
        })
    }

    pub(crate) fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub(crate) fn pin(&self, txn: &WriteTransaction, peers: Arc<[VerifyingKey]>) -> Result<()> {
        if peers.get(self.index) != Some(&self.public_key())
            || peers.is_empty()
            || !peers.len().is_power_of_two()
            || peers.len() > 1024
            || peers
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != peers.len()
        {
            return Err(corrupt());
        }
        let bytes: Vec<u8> = peers.iter().flat_map(|key| key.to_bytes()).collect();
        let mut table = txn.open_table(IDENTITY)?;
        let existing = table.get(1)?.map(|v| v.value().to_vec());
        match existing {
            Some(existing) if existing != bytes => return Err(corrupt()),
            None => {
                if table.get(2)?.is_some() {
                    return Err(corrupt());
                }
                let mut legacy = txn.open_table(LEGACY)?;
                for row in txn.open_table(PURGE_TERMINAL_EVIDENCE)?.iter()? {
                    let (key, value) = row?;
                    legacy.insert(
                        key.value(),
                        hash::tagged(b"fubix/legacy-node-evidence/v1", &[value.value()])
                            .as_bytes()
                            .as_slice(),
                    )?;
                }
                table.insert(1, bytes.as_slice())?;
            }
            Some(_) => {}
        }
        table.insert(2, [1].as_slice())?;
        txn.open_table(TERMINAL)?;
        self.peers.set(peers).map_err(|_| corrupt())
    }

    pub(crate) fn peers(&self) -> Result<&[VerifyingKey]> {
        self.peers.get().map(AsRef::as_ref).ok_or_else(corrupt)
    }
    pub(crate) fn owner(&self, locator: Locator) -> Result<usize> {
        Ok(owner(locator, self.peers()?.len()))
    }
    pub(crate) fn sign(
        &self,
        kind: EvidenceKind,
        binding: Digest,
        counts: PurgeTargetReport,
    ) -> Result<NodeEvidence> {
        Ok(NodeEvidence::sign(
            kind,
            membership_commitment(self.peers()?),
            u16::try_from(self.index).map_err(|_| corrupt())?,
            binding,
            (counts.removed_count, counts.missing_count),
            &self.key,
        ))
    }
    pub(crate) fn verify(
        &self,
        proof: &NodeEvidence,
        signer: usize,
        kind: EvidenceKind,
        binding: Digest,
    ) -> Result<()> {
        if proof.verify(self.peers()?, signer, kind, binding) {
            Ok(())
        } else {
            Err(corrupt())
        }
    }
}

pub(crate) fn owner(locator: Locator, count: usize) -> usize {
    let bytes = locator.to_bytes();
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) & count.saturating_sub(1)
}

#[derive(Debug, Clone)]
pub(crate) struct AuthorizedBatch {
    pub(crate) execution: PurgeExecution,
    pub(crate) targets: Vec<Locator>,
    pub(crate) proof: NodeEvidence,
}

pub(crate) fn authorization_binding(execution: &PurgeExecution, targets: &[Locator]) -> Digest {
    let mut writer = Writer::new();
    let mut map = writer.map(7);
    execution.receipt().encode(map.key(1));
    execution.authorized_at.encode(map.key(2));
    map.key(3).uint(u64::from(execution.next_index));
    map.key(4).uint(u64::from(execution.batch_index));
    map.key(5).bool(execution.finalize);
    map.key(6).bool(execution.terminal);
    purge_target_set_hash(targets).encode(map.key(7));
    map.finish();
    hash::tagged(b"fubix/node-authorization/v1", &[writer.as_slice()])
}

impl AuthorizedBatch {
    pub(crate) fn verify(&self, node: &NodeSigner) -> Result<()> {
        let start = self.execution.next_index as usize;
        if self.execution.terminal
            || self.targets.len() > MAX_PURGE_TARGETS
            || (self.targets.is_empty() && !self.execution.targets.is_empty())
            || self
                .execution
                .targets
                .get(start..start.saturating_add(self.targets.len()))
                != Some(self.targets.as_slice())
        {
            return Err(corrupt());
        }
        node.verify(
            &self.proof,
            node.owner(self.execution.anchor)?,
            EvidenceKind::Authorization,
            authorization_binding(&self.execution, &self.targets),
        )
    }
    pub(crate) fn partition(&self, index: usize, count: usize) -> Vec<Locator> {
        self.targets
            .iter()
            .copied()
            .filter(|target| owner(*target, count) == index)
            .collect()
    }
    pub(crate) fn result_binding(&self, targets: &[Locator]) -> Digest {
        hash::tagged(
            b"fubix/node-disposition/v1",
            &[
                &self.proof.to_canonical(),
                purge_target_set_hash(targets).as_bytes(),
            ],
        )
    }
    pub(crate) fn verify_results(
        &self,
        node: &NodeSigner,
        proofs: &[NodeEvidence],
    ) -> Result<PurgeTargetReport> {
        self.verify(node)?;
        if node.owner(self.execution.anchor)? != node.index {
            return Err(corrupt());
        }
        let count = node.peers()?.len();
        let expected: std::collections::BTreeSet<_> = self
            .targets
            .iter()
            .map(|target| owner(*target, count))
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        let mut report = PurgeTargetReport::default();
        for proof in proofs {
            let index = usize::from(proof.signer);
            let targets = self.partition(index, count);
            if targets.is_empty()
                || !seen.insert(index)
                || proof
                    .removed_count
                    .checked_add(proof.missing_count)
                    .map(|n| n as usize)
                    != Some(targets.len())
            {
                return Err(corrupt());
            }
            node.verify(
                proof,
                index,
                EvidenceKind::Disposition,
                self.result_binding(&targets),
            )?;
            report.merge(PurgeTargetReport {
                removed_count: proof.removed_count,
                missing_count: proof.missing_count,
            })?;
        }
        if seen != expected {
            return Err(corrupt());
        }
        Ok(report)
    }
}

pub(crate) fn terminal_binding(receipt: &DestructiveReceipt) -> Digest {
    fubix_proto::node::terminal_receipt_binding(receipt)
}

pub(crate) fn ack_binding(proof: &NodeEvidence) -> Digest {
    hash::tagged(b"fubix/node-terminal-ack/v1", &[&proof.to_canonical()])
}

pub(crate) fn store_terminal(
    txn: &WriteTransaction,
    key: &[u8; 52],
    proof: &NodeEvidence,
) -> Result<()> {
    txn.open_table(TERMINAL)?
        .insert(key, proof.to_canonical().as_slice())?;
    Ok(())
}

pub(crate) fn verify_terminal(
    txn: &WriteTransaction,
    key: &[u8; 52],
    receipt: &DestructiveReceipt,
) -> Result<()> {
    let table = txn.open_table(IDENTITY)?;
    let Some(pins) = table.get(1)? else {
        return if table.get(2)?.is_some() {
            Err(corrupt())
        } else {
            Ok(())
        };
    }; // Raw engine fixtures; production always pins.
    let peers = pins
        .value()
        .chunks_exact(32)
        .map(|bytes| {
            VerifyingKey::from_bytes(bytes.try_into().map_err(|_| corrupt())?)
                .map_err(|_| corrupt())
        })
        .collect::<Result<Vec<_>>>()?;
    if pins.value().len() != peers.len() * 32
        || peers.is_empty()
        || peers.len() > 1024
        || !peers.len().is_power_of_two()
        || peers
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != peers.len()
    {
        return Err(corrupt());
    }
    if let Some(value) = txn.open_table(TERMINAL)?.get(key)? {
        let proof = NodeEvidence::from_canonical(value.value()).map_err(|_| corrupt())?;
        if proof.verify(
            &peers,
            owner(receipt.locator, peers.len()),
            EvidenceKind::Terminal,
            terminal_binding(receipt),
        ) {
            return Ok(());
        }
        return Err(corrupt());
    }
    let digest = hash::tagged(b"fubix/legacy-node-evidence/v1", &[&receipt.to_canonical()]);
    if txn
        .open_table(LEGACY)?
        .get(key)?
        .is_some_and(|v| v.value() == digest.as_bytes())
    {
        return Ok(());
    }
    Err(corrupt())
}

pub(crate) fn remove_terminal(txn: &WriteTransaction, key: &[u8; 52]) -> Result<()> {
    txn.open_table(TERMINAL)?.remove(key)?;
    txn.open_table(LEGACY)?.remove(key)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Store, StoreConfig};
    use fubix_proto::ids::RequestNonce;
    use fubix_proto::time::Timestamp;
    use fubix_proto::wire::{Operation, PurgeManifest};
    use redb::Database;

    fn execution() -> PurgeExecution {
        PurgeExecution {
            anchor: Locator::from_bytes([2; 32]),
            operation: Operation::Delete,
            expected_generation: 7,
            expected_manifest: Digest::from_bytes([3; 32]),
            manifest: PurgeManifest {
                operation_id: RequestNonce::from_bytes([4; 16]),
                target_set_hash: purge_target_set_hash(&[]),
                total_targets: 0,
                batch_count: 0,
            },
            batch_index: 0,
            finalize: true,
            targets: vec![Locator::from_bytes([6; 32]), Locator::from_bytes([7; 32])],
            request_commitment: Digest::from_bytes([8; 32]),
            authorized_at: Timestamp::from_secs(10),
            absolute_max_expiry: Timestamp::from_secs(100),
            next_index: 0,
            removed_count: 0,
            missing_count: 0,
            terminal: false,
            terminal_sync_next: 0,
        }
    }

    fn nodes() -> (tempfile::TempDir, Vec<Database>, Vec<NodeSigner>) {
        let directory = tempfile::tempdir().unwrap();
        let databases: Vec<_> = (0..2)
            .map(|index| Database::create(directory.path().join(format!("{index}.redb"))).unwrap())
            .collect();
        let nodes: Vec<_> = databases
            .iter()
            .enumerate()
            .map(|(index, db)| {
                let txn = db.begin_write().unwrap();
                crate::engine::initialize(&txn).unwrap();
                let node = NodeSigner::open(&txn, index).unwrap();
                txn.commit().unwrap();
                node
            })
            .collect();
        let peers: Arc<[VerifyingKey]> = nodes.iter().map(NodeSigner::public_key).collect();
        for (node, db) in nodes.iter().zip(&databases) {
            let txn = db.begin_write().unwrap();
            node.pin(&txn, Arc::clone(&peers)).unwrap();
            txn.commit().unwrap();
        }
        (directory, databases, nodes)
    }

    #[test]
    fn exact_signed_partitions_reject_substitution_omission_duplicates_and_stale_progress() {
        let (_directory, _databases, nodes) = nodes();
        let source = execution();
        let proof = nodes[0]
            .sign(
                EvidenceKind::Authorization,
                authorization_binding(&source, &source.targets),
                PurgeTargetReport::default(),
            )
            .unwrap();
        let batch = AuthorizedBatch {
            execution: source.clone(),
            targets: source.targets.clone(),
            proof,
        };
        let results: Vec<_> = nodes
            .iter()
            .map(|node| {
                let targets = batch.partition(node.index, 2);
                node.sign(
                    EvidenceKind::Disposition,
                    batch.result_binding(&targets),
                    PurgeTargetReport {
                        removed_count: 1,
                        missing_count: 0,
                    },
                )
                .unwrap()
            })
            .collect();
        assert_eq!(
            batch.verify_results(&nodes[0], &results).unwrap(),
            PurgeTargetReport {
                removed_count: 2,
                missing_count: 0
            }
        );
        assert!(batch.verify_results(&nodes[0], &results[..1]).is_err());
        assert!(
            batch
                .verify_results(&nodes[0], &[results[0].clone(), results[0].clone()])
                .is_err()
        );
        assert!(batch.verify_results(&nodes[1], &results).is_err());
        let mut wrong_count = results.clone();
        wrong_count[0].removed_count = 2;
        assert!(batch.verify_results(&nodes[0], &wrong_count).is_err());
        let mut changed = batch.clone();
        changed.execution.next_index = 1;
        assert!(changed.verify(&nodes[1]).is_err());
        changed = batch.clone();
        changed.execution.expected_generation += 1;
        assert!(changed.verify(&nodes[1]).is_err());
        changed = batch.clone();
        changed.execution.request_commitment = Digest::from_bytes([9; 32]);
        assert!(changed.verify(&nodes[1]).is_err());
        changed = batch.clone();
        changed.targets.reverse();
        assert!(changed.verify(&nodes[1]).is_err());
        // Even another valid node signature cannot replace the anchor's key.
        changed = batch;
        changed.proof = nodes[1]
            .sign(
                EvidenceKind::Authorization,
                authorization_binding(&changed.execution, &changed.targets),
                PurgeTargetReport::default(),
            )
            .unwrap();
        assert!(changed.verify(&nodes[0]).is_err());
    }

    #[test]
    fn node_identities_survive_restart_and_refuse_silent_key_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = StoreConfig::new(directory.path());
        config.shards = 2;
        let store = Store::open(&config).unwrap();
        let keys = store.node_verifying_keys();
        assert_ne!(keys[0], keys[1]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(directory.path().join("shard-000.redb"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        drop(store);
        let store = Store::open(&config).unwrap();
        assert_eq!(keys, store.node_verifying_keys());
        drop(store);
        let db = Database::open(directory.path().join("shard-000.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(IDENTITY)
            .unwrap()
            .insert(0, [0xD1; 32].as_slice())
            .unwrap();
        txn.commit().unwrap();
        drop(db);
        assert!(matches!(
            Store::open(&config),
            Err(StoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn persisted_terminal_signature_refuses_unsigned_wrong_key_and_tampered_receipts() {
        let (_directory, databases, nodes) = nodes();
        let mut source = execution();
        source.terminal = true;
        source.next_index = 2;
        source.removed_count = 2;
        let receipt = source.receipt();
        let key = [10; 52];
        let txn = databases[1].begin_write().unwrap();
        assert!(verify_terminal(&txn, &key, &receipt).is_err());
        let wrong = nodes[1]
            .sign(
                EvidenceKind::Terminal,
                terminal_binding(&receipt),
                PurgeTargetReport::default(),
            )
            .unwrap();
        store_terminal(&txn, &key, &wrong).unwrap();
        assert!(verify_terminal(&txn, &key, &receipt).is_err());
        let proof = nodes[0]
            .sign(
                EvidenceKind::Terminal,
                terminal_binding(&receipt),
                PurgeTargetReport::default(),
            )
            .unwrap();
        store_terminal(&txn, &key, &proof).unwrap();
        verify_terminal(&txn, &key, &receipt).unwrap();
        let mut altered = receipt;
        altered.removed_count = 1;
        altered.missing_count = 1;
        assert!(verify_terminal(&txn, &key, &altered).is_err());
        txn.commit().unwrap();
        let txn = databases[1].begin_write().unwrap();
        verify_terminal(&txn, &key, &receipt).unwrap();
        txn.open_table(TERMINAL).unwrap().remove(&key).unwrap();
        assert!(verify_terminal(&txn, &key, &receipt).is_err());
        txn.abort().unwrap();
        let txn = databases[1].begin_write().unwrap();
        verify_terminal(&txn, &key, &receipt).unwrap();
    }

    #[test]
    fn a_missing_membership_cannot_reopen_legacy_intake() {
        let (_directory, databases, _nodes) = nodes();
        let txn = databases[0].begin_write().unwrap();
        txn.open_table(IDENTITY).unwrap().remove(1).unwrap();
        txn.commit().unwrap();
        let txn = databases[0].begin_write().unwrap();
        assert!(NodeSigner::open(&txn, 0).is_err());
        assert!(verify_terminal(&txn, &[12; 52], &execution().receipt()).is_err());
    }

    #[test]
    fn legacy_terminal_intake_is_exact_and_cannot_authorize_new_unsigned_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let db = Database::create(directory.path().join("legacy.redb")).unwrap();
        let mut source = execution();
        source.removed_count = 2;
        let receipt = source.receipt();
        let key = [11; 52];
        let txn = db.begin_write().unwrap();
        crate::engine::initialize(&txn).unwrap();
        txn.open_table(PURGE_TERMINAL_EVIDENCE)
            .unwrap()
            .insert(&key, receipt.to_canonical().as_slice())
            .unwrap();
        let node = NodeSigner::open(&txn, 0).unwrap();
        node.pin(&txn, Arc::from([node.public_key()])).unwrap();
        txn.commit().unwrap();
        let txn = db.begin_write().unwrap();
        verify_terminal(&txn, &key, &receipt).unwrap();
        assert!(verify_terminal(&txn, &[12; 52], &receipt).is_err());
        let mut altered = receipt;
        altered.request_commitment = Digest::from_bytes([13; 32]);
        assert!(verify_terminal(&txn, &key, &altered).is_err());
        let duplicate = node.public_key().to_bytes().repeat(2);
        txn.open_table(IDENTITY)
            .unwrap()
            .insert(1, duplicate.as_slice())
            .unwrap();
        assert!(verify_terminal(&txn, &key, &receipt).is_err());
        txn.open_table(IDENTITY)
            .unwrap()
            .insert(1, node.public_key().to_bytes().as_slice())
            .unwrap();
        remove_terminal(&txn, &key).unwrap();
        assert!(verify_terminal(&txn, &key, &receipt).is_err());
    }
}
