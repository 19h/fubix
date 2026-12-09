//! Durable `redb`-backed append-only Merkle log store for `fubix-witnessd`.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey, VerifyingKey, random_array};
use fubix_proto::objects::WitnessCheckpoint;
use fubix_proto::time::Timestamp;
use fubix_proto::witness::{MerkleLog, SignedTreeHead, leaf_hash};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use zeroize::Zeroizing;

use crate::index;
use crate::wire::ConsistencyResponse;

const LEAVES: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("leaves");
const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");

const META_SIGNING_SEED: &str = "signing_seed";
const META_LATEST_STH: &str = "latest_sth";

/// Errors produced by the durable witness log store.
#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    /// Underlying `redb` database error.
    #[error("witness storage error: {0}")]
    Storage(String),
    /// Filesystem or permissions error.
    #[error("witness I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Persisted log state failed integrity validation.
    #[error("witness store integrity error: {0}")]
    Corrupt(String),
    /// Requested consistency range is out of bounds (`old_size > tree_size`).
    #[error("requested tree size {requested} exceeds current tree size {current}")]
    InvalidRange {
        /// Caller-supplied prior size.
        requested: u64,
        /// Current append-only log size.
        current: u64,
    },
    /// Configured log capacity has been reached.
    #[error("witness log capacity reached")]
    Full,
    /// OS entropy source failed.
    #[error("entropy failure: {0}")]
    Entropy(String),
}

impl From<redb::Error> for WitnessError {
    fn from(error: redb::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<redb::DatabaseError> for WitnessError {
    fn from(error: redb::DatabaseError) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<redb::TableError> for WitnessError {
    fn from(error: redb::TableError) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<redb::TransactionError> for WitnessError {
    fn from(error: redb::TransactionError) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<redb::CommitError> for WitnessError {
    fn from(error: redb::CommitError) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<redb::StorageError> for WitnessError {
    fn from(error: redb::StorageError) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<redb::SetDurabilityError> for WitnessError {
    fn from(error: redb::SetDurabilityError) -> Self {
        Self::Storage(error.to_string())
    }
}

struct WitnessState {
    size: u64,
    latest_sth: Option<SignedTreeHead>,
}

/// Thread-safe, crash-durable append-only Merkle consistency witness store.
pub struct WitnessStore {
    db: Database,
    signer: SigningKey,
    state: Mutex<WitnessState>,
    max_entries: u64,
}

impl core::fmt::Debug for WitnessStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WitnessStore")
            .field("verifying_key", &self.signer.verifying_key())
            .field("tree_size", &self.tree_size())
            .finish_non_exhaustive()
    }
}

impl WitnessStore {
    /// Generates and writes a dedicated owner-only (`0600`) 32-byte witness
    /// Ed25519 signing seed file, failing if the file already exists.
    pub fn init_key_file(path: &Path) -> Result<VerifyingKey, WitnessError> {
        ensure_private_parent(path)?;
        reject_symlink(path)?;
        let seed = Zeroizing::new(
            random_array::<32>().map_err(|error| WitnessError::Entropy(error.to_string()))?,
        );
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc_o_nofollow());
        }
        let mut file = options.open(path)?;
        file.write_all(&*seed)?;
        file.sync_all()?;
        let signer = SigningKey::from_seed(&SymmetricKey::new(*seed));
        Ok(signer.verifying_key())
    }

    /// Opens or initializes the durable witness database and verifies persisted
    /// Merkle log integrity against the latest persisted `SignedTreeHead`.
    pub fn open(db_path: &Path, key_path: Option<&Path>) -> Result<Self, WitnessError> {
        Self::open_bounded(db_path, key_path, u64::MAX)
    }

    /// Opens a log with a hard admission ceiling, preserving historical proofs when full.
    pub fn open_bounded(
        db_path: &Path,
        key_path: Option<&Path>,
        max_entries: u64,
    ) -> Result<Self, WitnessError> {
        ensure_private_parent(db_path)?;
        reject_symlink(db_path)?;

        let db = if db_path.exists() {
            Database::open(db_path)?
        } else {
            let db = Database::create(db_path)?;
            restrict_file_mode(db_path)?;
            db
        };

        // Ensure tables exist.
        {
            let write = db.begin_write()?;
            let _ = write.open_table(LEAVES)?;
            let _ = write.open_table(META)?;
            write.commit()?;
        }

        let signer = match key_path {
            Some(path) => load_key_file(path)?,
            None => load_or_create_db_key(&db)?,
        };

        let (leaves, latest_sth) = load_persisted_log(&db, signer.verifying_key())?;
        let log = MerkleLog::from_leaves(leaves);
        if let Some(sth) = latest_sth
            && (sth.tree_size != log.len() || sth.root != log.root() || !sth.verify())
        {
            return Err(WitnessError::Corrupt(
                "persisted SignedTreeHead contradicts persisted Merkle leaves".into(),
            ));
        }

        let size = log.len();
        if size != 0 && latest_sth.is_none() {
            return Err(WitnessError::Corrupt(
                "nonempty log lacks a signed head".into(),
            ));
        }
        // Recreate the derived index from verified leaves on first upgrade.
        let write = db.begin_write()?;
        {
            use redb::ReadableTableMetadata as _;
            let mut table = write.open_table(index::NODES)?;
            if table.is_empty()? {
                for (offset, digest) in log.leaves().iter().enumerate() {
                    index::append(&mut table, offset as u64, *digest)?;
                }
            }
            if index::root(&table, 0, size)? != log.root() {
                return Err(WitnessError::Corrupt(
                    "Merkle index disagrees with durable log".into(),
                ));
            }
        }
        write.commit()?;
        Ok(Self {
            db,
            signer,
            max_entries,
            state: Mutex::new(WitnessState { size, latest_sth }),
        })
    }

    /// The witness's Ed25519 verifying key (public pin root).
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signer.verifying_key()
    }

    /// Current number of committed entries in the append-only log.
    pub fn tree_size(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .size
    }

    /// Reads the durable log length and verifies it matches the serving state.
    pub fn ready_size(&self) -> Result<u64, WitnessError> {
        use redb::ReadableTableMetadata as _;
        let state = self
            .state
            .lock()
            .map_err(|_| WitnessError::Corrupt("witness state poisoned".into()))?;
        let size = self.db.begin_read()?.open_table(LEAVES)?.len()?;
        if size != state.size {
            return Err(WitnessError::Corrupt("durable log size mismatch".into()));
        }
        if size >= self.max_entries {
            return Err(WitnessError::Full);
        }
        Ok(size)
    }

    /// Returns the latest signed tree head (signing the empty root if the log
    /// has not yet received any submissions).
    pub fn signed_tree_head(&self, now: Timestamp) -> Result<SignedTreeHead, WitnessError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sth) = guard.latest_sth {
            return Ok(sth);
        }
        let sth = MerkleLog::new().sign(&self.signer, now);
        persist_sth(&self.db, &sth)?;
        guard.latest_sth = Some(sth);
        Ok(sth)
    }

    /// Appends one opaque Head manifest commitment durably and returns a signed
    /// [`WitnessCheckpoint`] proving inclusion (and optional consistency from
    /// `prior_tree_size`).
    pub fn submit(
        &self,
        manifest_generation: u64,
        manifest_digest: Digest,
        prior_tree_size: Option<u64>,
        now: Timestamp,
    ) -> Result<WitnessCheckpoint, WitnessError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current_size = guard.size;
        if let Some(old_size) = prior_tree_size
            && old_size > current_size
        {
            return Err(WitnessError::InvalidRange {
                requested: old_size,
                current: current_size,
            });
        }

        if current_size >= self.max_entries {
            return Err(WitnessError::Full);
        }
        let leaf_bytes = WitnessCheckpoint::leaf_bytes(manifest_generation, manifest_digest);
        let leaf_digest = leaf_hash(&leaf_bytes);

        let leaf_index = current_size;
        let size = current_size.checked_add(1).ok_or(WitnessError::Full)?;
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        let (tree_head, inclusion_proof, consistency_proof) = {
            let mut nodes = write.open_table(index::NODES)?;
            let inclusion = index::append(&mut nodes, leaf_index, leaf_digest)?;
            let root = index::root(&nodes, 0, size)?;
            let witness = self.signer.verifying_key();
            let signature = self.signer.sign(
                fubix_proto::labels::WITNESS_TREE_HEAD,
                &SignedTreeHead::signing_bytes(witness, size, root, now),
            );
            let head = SignedTreeHead {
                witness,
                tree_size: size,
                root,
                signed_at: now,
                signature,
            };
            (
                head,
                inclusion,
                index::consistency(&nodes, prior_tree_size.unwrap_or(0), size)?,
            )
        };
        {
            let mut leaves = write.open_table(LEAVES)?;
            leaves.insert(leaf_index, leaf_digest.as_bytes().as_slice())?;
            let mut meta = write.open_table(META)?;
            let encoded_sth = tree_head.to_canonical();
            meta.insert(META_LATEST_STH, encoded_sth.as_slice())?;
        }
        write.commit()?;

        guard.size = size;
        guard.latest_sth = Some(tree_head);

        Ok(WitnessCheckpoint {
            manifest_generation,
            manifest_digest,
            leaf_index,
            tree_head,
            inclusion_proof,
            consistency_proof,
        })
    }

    /// Reads a bounded historical path from one committed index snapshot.
    pub fn historical_path(
        &self,
        range: fubix_proto::witness::ConsistencyRange,
    ) -> Result<fubix_proto::witness::ConsistencyPath, WitnessError> {
        use redb::ReadableTableMetadata as _;
        let read = self.db.begin_read()?;
        let current = read.open_table(LEAVES)?.len()?;
        if range.old > range.new || range.new > current {
            return Err(WitnessError::InvalidRange {
                requested: range.old.max(range.new),
                current,
            });
        }
        Ok(fubix_proto::witness::ConsistencyPath(index::consistency(
            &read.open_table(index::NODES)?,
            range.old,
            range.new,
        )?))
    }

    /// Computes a consistency proof from `old_size` to the current tree head.
    pub fn consistency(
        &self,
        old_size: u64,
        now: Timestamp,
    ) -> Result<ConsistencyResponse, WitnessError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current = guard.size;
        if old_size > current {
            return Err(WitnessError::InvalidRange {
                requested: old_size,
                current,
            });
        }
        let tree_head = if let Some(sth) = guard.latest_sth {
            sth
        } else {
            let sth = MerkleLog::new().sign(&self.signer, now);
            persist_sth(&self.db, &sth)?;
            guard.latest_sth = Some(sth);
            sth
        };
        let read = self.db.begin_read()?;
        let proof = index::consistency(&read.open_table(index::NODES)?, old_size, current)?;
        Ok(ConsistencyResponse { tree_head, proof })
    }
}

fn persist_sth(db: &Database, sth: &SignedTreeHead) -> Result<(), WitnessError> {
    let mut write = db.begin_write()?;
    write.set_durability(Durability::Immediate)?;
    {
        let mut meta = write.open_table(META)?;
        let encoded = sth.to_canonical();
        meta.insert(META_LATEST_STH, encoded.as_slice())?;
    }
    write.commit()?;
    Ok(())
}

fn load_or_create_db_key(db: &Database) -> Result<SigningKey, WitnessError> {
    {
        let read = db.begin_read()?;
        let meta = read.open_table(META)?;
        if let Some(value) = meta.get(META_SIGNING_SEED)? {
            let bytes = value.value();
            let seed: [u8; 32] = bytes.try_into().map_err(|_| {
                WitnessError::Corrupt("persisted witness signing seed has invalid length".into())
            })?;
            return Ok(SigningKey::from_seed(&SymmetricKey::new(seed)));
        }
    }
    let seed = Zeroizing::new(
        random_array::<32>().map_err(|error| WitnessError::Entropy(error.to_string()))?,
    );
    let mut write = db.begin_write()?;
    write.set_durability(Durability::Immediate)?;
    {
        let mut meta = write.open_table(META)?;
        meta.insert(META_SIGNING_SEED, seed.as_slice())?;
    }
    write.commit()?;
    Ok(SigningKey::from_seed(&SymmetricKey::new(*seed)))
}

fn load_key_file(path: &Path) -> Result<SigningKey, WitnessError> {
    reject_symlink(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(WitnessError::Corrupt(format!(
                "witness key file {} must be owner-only (chmod 600)",
                path.display()
            )));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc_o_nofollow());
    }
    let mut file = options.open(path)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    file.read_to_end(&mut bytes)?;
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        WitnessError::Corrupt(format!(
            "witness key file {} must contain exactly 32 raw seed bytes",
            path.display()
        ))
    })?;
    Ok(SigningKey::from_seed(&SymmetricKey::new(seed)))
}

fn load_persisted_log(
    db: &Database,
    expected_key: VerifyingKey,
) -> Result<(Vec<Digest>, Option<SignedTreeHead>), WitnessError> {
    let read = db.begin_read()?;
    let leaves_table = read.open_table(LEAVES)?;
    let mut leaves = Vec::new();
    for entry in leaves_table.iter()? {
        let (index, raw) = entry?;
        let expected_index = leaves.len() as u64;
        if index.value() != expected_index {
            return Err(WitnessError::Corrupt(format!(
                "non-contiguous Merkle leaf index {} (expected {expected_index})",
                index.value()
            )));
        }
        let digest_bytes: [u8; 32] = raw.value().try_into().map_err(|_| {
            WitnessError::Corrupt("persisted leaf digest has invalid length".into())
        })?;
        leaves.push(Digest::from_bytes(digest_bytes));
    }

    let meta = read.open_table(META)?;
    let latest_sth = match meta.get(META_LATEST_STH)? {
        Some(raw) => {
            let sth = SignedTreeHead::from_canonical(raw.value()).map_err(|_| {
                WitnessError::Corrupt("persisted SignedTreeHead is malformed".into())
            })?;
            if sth.witness != expected_key {
                return Err(WitnessError::Corrupt(
                    "persisted SignedTreeHead belongs to a different witness key".into(),
                ));
            }
            Some(sth)
        }
        None => None,
    };
    Ok((leaves, latest_sth))
}

fn ensure_private_parent(path: &Path) -> Result<(), WitnessError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn reject_symlink(path: &Path) -> Result<(), WitnessError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(WitnessError::Corrupt(format!(
            "refusing to follow symlink at {}",
            path.display()
        )));
    }
    Ok(())
}

fn restrict_file_mode(path: &Path) -> Result<(), WitnessError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
}
