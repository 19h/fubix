//! Durable roots of completed, aligned Merkle subtrees, keyed by (start, width).
use crate::store::WitnessError;
use fubix_proto::crypto::Digest;
use fubix_proto::witness::{empty_root, node_hash};
use redb::{ReadableTable, Table, TableDefinition};

pub(super) const NODES: TableDefinition<'_, (u64, u64), &[u8]> =
    TableDefinition::new("merkle_nodes_v1");

type Nodes<'a> = Table<'a, (u64, u64), &'static [u8]>;

fn split(size: u64) -> u64 {
    1 << (size - 1).ilog2()
}

pub(super) fn root(
    table: &impl ReadableTable<(u64, u64), &'static [u8]>,
    start: u64,
    size: u64,
) -> Result<Digest, WitnessError> {
    if size == 0 {
        return Ok(empty_root());
    }
    if size.is_power_of_two() {
        let bytes = table
            .get((start, size))?
            .ok_or_else(|| WitnessError::Corrupt("missing Merkle node".into()))?;
        return Ok(Digest::from_bytes(bytes.value().try_into().map_err(
            |_| WitnessError::Corrupt("invalid Merkle node".into()),
        )?));
    }
    let left = split(size);
    Ok(node_hash(
        root(table, start, left)?,
        root(table, start + left, size - left)?,
    ))
}

/// Append one leaf and collect its inclusion path, nearest sibling first.
pub(super) fn append(
    table: &mut Nodes<'_>,
    index: u64,
    mut digest: Digest,
) -> Result<Vec<Digest>, WitnessError> {
    let mut width = 1u64;
    let mut start = index;
    table.insert((start, width), digest.as_bytes().as_slice())?;
    let mut siblings = Vec::new();
    while start & width != 0 {
        start -= width;
        let left = root(table, start, width)?;
        siblings.push(left);
        digest = node_hash(left, digest);
        width *= 2;
        table.insert((start, width), digest.as_bytes().as_slice())?;
    }
    // Older peaks are siblings of the incomplete right-hand subtree.
    while start != 0 {
        width = 1 << start.trailing_zeros();
        start -= width;
        siblings.push(root(table, start, width)?);
    }
    Ok(siblings)
}

pub(super) fn consistency(
    table: &impl ReadableTable<(u64, u64), &'static [u8]>,
    old: u64,
    size: u64,
) -> Result<Vec<Digest>, WitnessError> {
    fn visit(
        table: &impl ReadableTable<(u64, u64), &'static [u8]>,
        start: u64,
        old: u64,
        size: u64,
        anchored: bool,
        proof: &mut Vec<Digest>,
    ) -> Result<(), WitnessError> {
        if old == size {
            if !anchored {
                proof.push(root(table, start, size)?);
            }
        } else {
            let left = split(size);
            if old <= left {
                visit(table, start, old, left, anchored, proof)?;
                proof.push(root(table, start + left, size - left)?);
            } else {
                visit(table, start + left, old - left, size - left, false, proof)?;
                proof.push(root(table, start, left)?);
            }
        }
        Ok(())
    }
    let mut proof = Vec::new();
    if old > 0 {
        visit(table, 0, old, size, true, &mut proof)?;
    }
    Ok(proof)
}
