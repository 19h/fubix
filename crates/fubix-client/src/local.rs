//! Encrypted local state and the transaction journal.
//!
//! # Fail closed
//!
//! §6.2.19 records a specific and expensive bug: a client that catches every
//! Shelf decryption failure, reports an error, and then initialises an *empty*
//! Shelf. The next save overwrites still-recoverable ciphertext with nothing.
//! Recovery becomes impossible after the fact, and the moment it became
//! impossible is invisible.
//!
//! This store therefore distinguishes three states and never conflates them:
//!
//! * **absent** — no Shelf has been written. A new one may be created.
//! * **present and valid** — the Shelf opens.
//! * **present and invalid** — something is there and it does not open.
//!
//! The third state *poisons* the store. The bad ciphertext is kept, every write
//! is refused, and clearing it requires an explicit call whose name says what it
//! does ([`LocalStore::discard_unreadable_shelf`]). A user who mistyped a
//! passphrase gets an error; a user whose disk flipped a bit still has their
//! ciphertext.
//!
//! # The journal
//!
//! §6.2.29: creating a Drop writes two objects, and a failure between them leaves
//! an orphan the user cannot see and cannot reach. Retrying blindly creates a
//! second Drop. The journal records the intent under a stable operation
//! identifier before the first write, advances through named phases, and — this
//! is the part that matters — retains the capability link, so an interrupted
//! creation can be *surfaced* rather than silently abandoned.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{SymmetricKey, aead};
use fubix_proto::ids::{Locator, OperationId, RequestNonce};
use fubix_proto::keys::RootKeys;
use fubix_proto::time::Timestamp;
use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};

use crate::error::{ClientError, Result};
use crate::mutation::PendingDestructiveOperation;
use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
use crate::shelf::{Shelf, ShelfProfile};

/// Encrypted client state, keyed by a short name.
const STATE: TableDefinition<'static, &str, &[u8]> = TableDefinition::new("state");
/// Journal entries, keyed by operation identifier.
const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
/// Exact signed CAS requests and expected successors, keyed by request nonce.
const MUTATIONS: TableDefinition<'static, &[u8; 16], &[u8]> =
    TableDefinition::new("pending_mutations");
/// Exact signed purge/delete begin commands, keyed by their operation identity.
const DESTRUCTIVE: TableDefinition<'static, &[u8; 16], &[u8]> =
    TableDefinition::new("pending_destructive");

const SHELF_KEY: &str = "shelf";
const SHELF_REVISION_KEY: &str = "shelf_revision";

/// An operating-system writer lock held from the first local read through the
/// final journal/Shelf write. Cloned local handles share one lease; another
/// process or command cannot enter the transaction sequence concurrently.
struct LocalWriterLease {
    _file: File,
    path: PathBuf,
}

impl core::fmt::Debug for LocalWriterLease {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("LocalWriterLease")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl LocalWriterLease {
    fn acquire(state_path: &Path) -> Result<Arc<Self>> {
        let mut lock_name = state_path.as_os_str().to_os_string();
        lock_name.push(".writer.lock");
        let path = PathBuf::from(lock_name);
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        refuse_symlink(state_path)?;
        refuse_symlink(&path)?;
        let file = open_private_lockfile(&path)?;
        let mut last_error = None;
        for attempt in 0..5 {
            match file.try_lock() {
                Ok(()) => {
                    last_error = None;
                    break;
                }
                Err(error) => {
                    last_error = Some(error);
                    if attempt < 4 {
                        std::thread::sleep(core::time::Duration::from_millis(10));
                    }
                }
            }
        }
        if let Some(error) = last_error {
            return Err(ClientError::LocalState(format!(
                "local state is already held by another writer ({}): {error}",
                path.display()
            )));
        }
        Ok(Arc::new(Self { _file: file, path }))
    }
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        if !dir.as_os_str().is_empty() && !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
    }
    #[cfg(not(unix))]
    {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
    }
    Ok(())
}

fn refuse_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ClientError::LocalState(format!(
            "refusing to follow symbolic link at {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ClientError::LocalState(error.to_string())),
    }
}

fn tighten_file_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(ClientError::LocalState(format!(
                "refusing to modify symbolic link at {}",
                path.display()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn open_private_lockfile(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let nofollow = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0);
        options.mode(0o600).custom_flags(nofollow);
    }
    let file = options
        .open(path)
        .map_err(|error| ClientError::LocalState(error.to_string()))?;
    tighten_file_mode(path)?;
    Ok(file)
}
/// How far a multi-object operation has progressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The intent is recorded; nothing has been written to the service.
    Intended = 1,
    /// Immutable objects — revisions, events — have been written.
    ObjectsWritten = 2,
    /// The Head has been written, so the Drop exists and is reachable.
    HeadWritten = 3,
    /// The Shelf has recorded it. The operation is finished.
    Recorded = 4,
}

impl Phase {
    const fn code(self) -> u64 {
        self as u64
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Intended),
            2 => Some(Self::ObjectsWritten),
            3 => Some(Self::HeadWritten),
            4 => Some(Self::Recorded),
            _ => None,
        }
    }

    /// What a client should do about an operation left in this phase.
    pub const fn recovery(self) -> &'static str {
        match self {
            Self::Intended => "nothing reached the service; the operation can simply be retried",
            Self::ObjectsWritten => {
                "some objects exist but nothing references them; they are unreachable and expire \
                 on their own"
            }
            Self::HeadWritten => {
                "the Drop exists and its link is recorded here; it is not yet in the Shelf"
            }
            Self::Recorded => "the operation completed",
        }
    }

    /// Whether an operation in this phase produced something the user can still reach.
    pub const fn left_something_reachable(self) -> bool {
        matches!(self, Self::HeadWritten | Self::Recorded)
    }
}

/// One in-flight or interrupted operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// The stable identifier under which this operation is retried.
    pub id: OperationId,
    /// What was being done, for display.
    pub operation: String,
    /// How far it progressed.
    pub phase: Phase,
    /// When it started, by this device's clock.
    pub started_at: Timestamp,
    /// The capability link, once there is one.
    ///
    /// This is what turns a lost write into a recoverable one: even if the Shelf
    /// never learned about the Drop, the link is here.
    pub capability: Option<String>,
    /// Object addresses written so far.
    pub locators: Vec<Locator>,
}

impl Encode for JournalEntry {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        self.id.encode(map.key(1));
        map.key(2).text(&self.operation);
        map.key(3).uint(self.phase.code());
        self.started_at.encode(map.key(4));
        match &self.capability {
            None => map.key(5).null(),
            Some(link) => map.key(5).text(link),
        }
        let mut list = map.key(6).array(self.locators.len());
        for locator in &self.locators {
            locator.encode(list.item());
        }
        list.finish();
        map.finish();
    }
}

impl Decode for JournalEntry {
    fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
        let mut map = reader.map()?;
        let id = OperationId::decode(map.key(1)?)?;
        let operation = map.key(2)?.text_max(128)?.to_owned();
        let phase = Phase::from_code(map.key(3)?.uint()?).ok_or(
            fubix_proto::codec::CodecError::Invalid("unknown journal phase"),
        )?;
        let started_at = Timestamp::decode(map.key(4)?)?;
        let capability = map
            .key(5)?
            .option(|reader| reader.text_max(8192).map(str::to_owned))?;
        let locators = map.key(6)?.array(1024)?.collect(Locator::decode)?;
        map.end()?;
        Ok(Self {
            id,
            operation,
            phase,
            started_at,
            capability,
            locators,
        })
    }
}

/// Durable, encrypted client state.
#[derive(Debug)]
pub struct LocalStore {
    database: Database,
    key: SymmetricKey,
    poisoned: bool,
    poison_reason: Option<String>,
    loaded_shelf_revision: Option<u64>,
    loaded_shelf: Option<Shelf>,
    _writer_lease: Arc<LocalWriterLease>,
}

/// Read-only view over an existing local state file that does not take the
/// exclusive writer lease.
pub struct ReadOnlyLocalStore {
    database: redb::ReadOnlyDatabase,
    key: SymmetricKey,
}

impl core::fmt::Debug for ReadOnlyLocalStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReadOnlyLocalStore")
            .finish_non_exhaustive()
    }
}

impl ReadOnlyLocalStore {
    /// Opens an existing local store read-only, or returns `Ok(None)` if the
    /// database file does not exist yet.
    pub fn open_existing(path: &Path, key: SymmetricKey) -> Result<Option<Self>> {
        refuse_symlink(path)?;
        if !path.exists() {
            return Ok(None);
        }
        let database = redb::ReadOnlyDatabase::open(path)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(Some(Self { database, key }))
    }

    /// Loads the encrypted Shelf without modifying disk state.
    pub fn load_shelf(
        &self,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<Option<Shelf>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let Ok(table) = txn.open_table(STATE) else {
            return Ok(None);
        };
        let stored = table
            .get(SHELF_KEY)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        match stored {
            Some(bytes) => crate::shelf::import(bytes.value(), &self.key, profile, roots)
                .map(Some)
                .map_err(|_| ClientError::ShelfCorrupt),
            None => Ok(None),
        }
    }

    /// Pending creation journal entries, oldest first.
    pub fn pending(&self) -> Result<Vec<JournalEntry>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let Ok(table) = txn.open_table(JOURNAL) else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for row in table
            .iter()
            .map_err(|error| ClientError::LocalState(error.to_string()))?
        {
            let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
            let plaintext = aead::open(
                &self.key,
                fubix_proto::labels::LOCAL_JOURNAL_AAD,
                value.value(),
            )
            .map_err(|_| ClientError::LocalState("journal entry did not decrypt".into()))?;
            let entry = JournalEntry::from_canonical(&plaintext)
                .map_err(|_| ClientError::LocalState("journal entry is malformed".into()))?;
            entries.push(entry);
        }
        entries.sort_by_key(|entry| entry.started_at);
        Ok(entries)
    }

    /// Pending Head mutation journal entries.
    pub fn pending_mutations(&self) -> Result<Vec<PendingMutation>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let Ok(table) = txn.open_table(MUTATIONS) else {
            return Ok(Vec::new());
        };
        let mut pending = Vec::new();
        for row in table
            .iter()
            .map_err(|error| ClientError::LocalState(error.to_string()))?
        {
            let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
            pending.push(open_mutation(&self.key, value.value())?);
        }
        pending.sort_by_key(|mutation| mutation.successor.generation);
        Ok(pending)
    }

    /// Pending destructive journal entries.
    pub fn pending_destructive(&self) -> Result<Vec<PendingDestructiveOperation>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let Ok(table) = txn.open_table(DESTRUCTIVE) else {
            return Ok(Vec::new());
        };
        let mut pending = Vec::new();
        for row in table
            .iter()
            .map_err(|error| ClientError::LocalState(error.to_string()))?
        {
            let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
            let operation = open_destructive(&self.key, value.value())?;
            operation.prepared_requests()?;
            pending.push(operation);
        }
        pending.sort_by_key(|operation| operation.operation_id);
        Ok(pending)
    }
}

/// Re-openable native mutation journal used by a [`crate::Drop`].
///
/// It retains no open database handle, so ordinary CLI Shelf operations can use
/// the same file between callbacks without lock-order surprises.
#[derive(Debug, Clone)]
pub struct FileMutationJournal {
    path: PathBuf,
    key: SymmetricKey,
    profile: ShelfProfile,
    roots: Option<RootKeys>,
    writer_lease: Arc<LocalWriterLease>,
}

impl FileMutationJournal {
    /// Describes the encrypted local state that must be updated around CAS.
    pub fn new(
        path: PathBuf,
        key: SymmetricKey,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<Self> {
        let writer_lease = LocalWriterLease::acquire(&path)?;
        Ok(Self {
            path,
            key,
            profile,
            roots,
            writer_lease,
        })
    }

    /// Opens a database handle under this journal's command-wide writer lease.
    pub fn local_store(&self) -> Result<LocalStore> {
        LocalStore::open_with_lease(&self.path, self.key.clone(), Arc::clone(&self.writer_lease))
    }
}

impl MutationJournal for FileMutationJournal {
    fn prepare<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move { self.local_store()?.prepare_mutation(mutation) })
    }

    fn accepted<'a>(
        &'a self,
        mutation: &'a PendingMutation,
        observation: &'a crate::AuthenticatedObservation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move {
            self.local_store()?.anchor_reconciled_mutation(
                mutation,
                observation,
                self.profile,
                self.roots.clone(),
            )
        })
    }

    fn prepare_destructive<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move { self.local_store()?.prepare_destructive(operation) })
    }

    fn terminal_destructive<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
        receipt: &'a fubix_proto::wire::DestructiveReceipt,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move {
            self.local_store()?.terminal_destructive(
                operation,
                receipt,
                self.profile,
                self.roots.clone(),
            )
        })
    }

    fn terminal_compaction<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
        receipt: &'a fubix_proto::wire::DestructiveReceipt,
        observation: &'a crate::AuthenticatedObservation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move {
            self.local_store()?.terminal_compaction(
                operation,
                receipt,
                observation,
                self.profile,
                self.roots.clone(),
            )
        })
    }
}

fn seal_mutation(key: &SymmetricKey, mutation: &PendingMutation) -> Result<Vec<u8>> {
    Ok(aead::seal(
        key,
        fubix_proto::labels::LOCAL_MUTATION_AAD,
        &mutation.to_canonical(),
    )?)
}

fn open_mutation(key: &SymmetricKey, sealed: &[u8]) -> Result<PendingMutation> {
    let plaintext = aead::open(key, fubix_proto::labels::LOCAL_MUTATION_AAD, sealed)
        .map_err(|_| ClientError::LocalState("mutation journal did not decrypt".into()))?;
    PendingMutation::from_canonical(&plaintext)
        .map_err(|_| ClientError::LocalState("mutation journal is malformed".into()))
}

fn seal_destructive(
    key: &SymmetricKey,
    operation: &PendingDestructiveOperation,
) -> Result<Vec<u8>> {
    Ok(aead::seal(
        key,
        fubix_proto::labels::LOCAL_DESTRUCTIVE_AAD,
        &operation.to_canonical(),
    )?)
}

fn open_destructive(key: &SymmetricKey, sealed: &[u8]) -> Result<PendingDestructiveOperation> {
    let plaintext = aead::open(key, fubix_proto::labels::LOCAL_DESTRUCTIVE_AAD, sealed)
        .map_err(|_| ClientError::LocalState("destructive journal did not decrypt".into()))?;
    PendingDestructiveOperation::from_canonical(&plaintext)
        .map_err(|_| ClientError::LocalState("destructive journal is malformed".into()))
}

fn decode_shelf_revision(bytes: &[u8]) -> Result<u64> {
    let encoded: [u8; 8] = bytes
        .try_into()
        .map_err(|_| ClientError::LocalState("local Shelf revision counter is malformed".into()))?;
    Ok(u64::from_be_bytes(encoded))
}

fn validate_shelf_progress(previous: Option<&Shelf>, next: &Shelf) -> Result<()> {
    let Some(previous) = previous else {
        return Ok(());
    };
    if previous.profile() != next.profile() {
        return Err(ClientError::LocalState(
            "local Shelf profile changed during one writer transaction".into(),
        ));
    }
    for prior in previous.entries() {
        let Some(proposed) = next.get(prior.scope) else {
            // Explicit forget/prune removes the complete descriptor. The
            // revision fence still prevents a stale empty Shelf from doing so.
            continue;
        };
        if proposed.head_locator != prior.head_locator
            || proposed.absolute_max_expiry != prior.absolute_max_expiry
        {
            return Err(ClientError::LocalState(
                "local Shelf descriptor identity regressed".into(),
            ));
        }
        match (&prior.checkpoint, &proposed.checkpoint) {
            (Some(_), None) => {
                return Err(ClientError::LocalState(
                    "local Shelf checkpoint was removed in place".into(),
                ));
            }
            (Some(old), Some(new)) if new.generation < old.generation => {
                return Err(ClientError::LocalState(
                    "local Shelf checkpoint generation regressed".into(),
                ));
            }
            (Some(old), Some(new))
                if new.generation == old.generation
                    && (new.manifest_digest != old.manifest_digest
                        || new.authority_commitment != old.authority_commitment) =>
            {
                return Err(ClientError::LocalState(
                    "local Shelf checkpoint forked at an anchored generation".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

impl LocalStore {
    /// Opens (or creates) a local store at `path`, encrypted under `key`.
    pub fn open(path: &Path, key: SymmetricKey) -> Result<Self> {
        let writer_lease = LocalWriterLease::acquire(path)?;
        Self::open_with_lease(path, key, writer_lease)
    }

    fn open_with_lease(
        path: &Path,
        key: SymmetricKey,
        writer_lease: Arc<LocalWriterLease>,
    ) -> Result<Self> {
        refuse_symlink(path)?;
        let database =
            Database::create(path).map_err(|error| ClientError::LocalState(error.to_string()))?;
        tighten_file_mode(path)?;
        let needs_init = {
            let txn = database
                .begin_read()
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(STATE).is_err()
                || txn.open_table(JOURNAL).is_err()
                || txn.open_table(MUTATIONS).is_err()
                || txn.open_table(DESTRUCTIVE).is_err()
        };
        if needs_init {
            let txn = database
                .begin_write()
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(STATE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(JOURNAL)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(MUTATIONS)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(DESTRUCTIVE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.commit()
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        Ok(Self {
            database,
            key,
            poisoned: false,
            poison_reason: None,
            loaded_shelf_revision: None,
            loaded_shelf: None,
            _writer_lease: writer_lease,
        })
    }

    /// Whether the store refuses writes because its Shelf did not decrypt.
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Underlying failure reason when [`Self::is_poisoned`] is true.
    pub fn poison_reason(&self) -> Option<&str> {
        self.poison_reason.as_deref()
    }

    /// Reclaims unused B-tree pages inside the local state database.
    pub fn compact(&mut self) -> Result<bool> {
        self.database
            .compact()
            .map_err(|error| ClientError::LocalState(error.to_string()))
    }

    /// Loads the Shelf.
    ///
    /// Returns `Ok(None)` only when nothing was ever stored. Ciphertext that does
    /// not open poisons the store and returns [`ClientError::ShelfCorrupt`].
    pub fn load_shelf(
        &mut self,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<Option<Shelf>> {
        let revision = self
            .read(STATE, SHELF_REVISION_KEY)?
            .map_or(Ok(0), |bytes| decode_shelf_revision(&bytes))?;
        self.loaded_shelf_revision = Some(revision);
        self.loaded_shelf = None;
        let stored = self.read(STATE, SHELF_KEY)?;
        let shelf = match stored {
            Some(bytes) => match crate::shelf::import(&bytes, &self.key, profile, roots) {
                Ok(shelf) => {
                    self.poison_reason = None;
                    Some(shelf)
                }
                Err(error) => {
                    tracing::warn!(reason = %error, "local Shelf failed to open; store is poisoned");
                    self.poisoned = true;
                    self.poison_reason = Some(error.to_string());
                    return Err(ClientError::ShelfCorrupt);
                }
            },
            None => None,
        };
        self.loaded_shelf.clone_from(&shelf);
        Ok(shelf)
    }

    /// Saves the Shelf, refusing while the store is poisoned.
    pub fn save_shelf(&mut self, shelf: &Shelf) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        let sealed = crate::shelf::export(shelf, &self.key)?;
        self.commit_shelf_revision(shelf, &sealed, None, None)
    }

    /// Persists an exact expected successor before its CAS is sent.
    pub fn prepare_mutation(&self, mutation: &PendingMutation) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        let sealed = seal_mutation(&self.key, mutation)?;
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let table = txn
                .open_table(DESTRUCTIVE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            for row in table
                .iter()
                .map_err(|error| ClientError::LocalState(error.to_string()))?
            {
                let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
                let operation = open_destructive(&self.key, value.value())?;
                if operation.scope == mutation.scope {
                    return Err(ClientError::LocalState(
                        "a destructive operation is pending for this Drop".into(),
                    ));
                }
            }
        }
        {
            let mut table = txn
                .open_table(MUTATIONS)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            for row in table
                .iter()
                .map_err(|error| ClientError::LocalState(error.to_string()))?
            {
                let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
                let existing = open_mutation(&self.key, value.value())?;
                if existing.scope == mutation.scope
                    && existing.request_nonce != mutation.request_nonce
                {
                    return Err(ClientError::LocalState(
                        "another Head mutation is already pending for this Drop".into(),
                    ));
                }
            }
            table
                .insert(mutation.request_nonce.as_bytes(), sealed.as_slice())
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
    }

    /// Atomically advances the local Shelf anchor and the mutation phase after
    /// CAS acknowledgement.
    pub fn anchor_mutation(
        &mut self,
        mutation: &PendingMutation,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<()> {
        self.anchor_mutation_with(mutation, profile, roots, |shelf| {
            shelf.anchor_mutation(mutation)
        })
    }

    /// Atomically anchors the highest authenticated remote state observed
    /// while reconciling a prepared mutation.
    pub fn anchor_reconciled_mutation(
        &mut self,
        mutation: &PendingMutation,
        observation: &crate::AuthenticatedObservation,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<()> {
        self.anchor_mutation_with(mutation, profile, roots, |shelf| {
            shelf.anchor_reconciled_mutation(mutation, observation)
        })
    }

    fn anchor_mutation_with<F>(
        &mut self,
        mutation: &PendingMutation,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
        anchor: F,
    ) -> Result<()>
    where
        F: FnOnce(&mut Shelf) -> Result<()>,
    {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        let mut shelf = match self.load_shelf(profile, roots.clone())? {
            Some(shelf) => shelf,
            None => match profile {
                ShelfProfile::LocalOnly | ShelfProfile::Recoverable => {
                    Shelf::with_roots(profile, roots)?
                }
                ShelfProfile::Ephemeral => {
                    return Err(ClientError::LocalState(
                        "ephemeral mutations cannot satisfy durable success".into(),
                    ));
                }
            },
        };
        anchor(&mut shelf)?;
        let shelf_sealed = crate::shelf::export(&shelf, &self.key)?;
        let mut anchored = mutation.clone();
        anchored.phase = MutationPhase::LocallyAnchored;
        let mutation_sealed = seal_mutation(&self.key, &anchored)?;
        self.commit_shelf_revision(
            &shelf,
            &shelf_sealed,
            Some((&anchored, mutation_sealed.as_slice())),
            None,
        )
    }

    fn commit_shelf_revision(
        &mut self,
        shelf: &Shelf,
        shelf_sealed: &[u8],
        mutation: Option<(&PendingMutation, &[u8])>,
        retire_destructive: Option<RequestNonce>,
    ) -> Result<()> {
        let loaded_revision = self.loaded_shelf_revision.ok_or_else(|| {
            ClientError::LocalState("Shelf must be loaded before it can be saved".into())
        })?;
        validate_shelf_progress(self.loaded_shelf.as_ref(), shelf)?;
        let next_revision = loaded_revision.checked_add(1).ok_or_else(|| {
            ClientError::LocalState("local Shelf revision counter exhausted".into())
        })?;
        let next_revision_bytes = next_revision.to_be_bytes();
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let mut state = txn
                .open_table(STATE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            let current_revision = {
                let stored = state
                    .get(SHELF_REVISION_KEY)
                    .map_err(|error| ClientError::LocalState(error.to_string()))?;
                stored.map_or(Ok(0), |value| decode_shelf_revision(value.value()))?
            };
            if current_revision != loaded_revision {
                return Err(ClientError::LocalState(
                    "stale local Shelf writer was fenced out".into(),
                ));
            }
            state
                .insert(SHELF_KEY, shelf_sealed)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            state
                .insert(SHELF_REVISION_KEY, next_revision_bytes.as_slice())
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        if let Some((anchored, sealed)) = mutation {
            txn.open_table(MUTATIONS)
                .map_err(|error| ClientError::LocalState(error.to_string()))?
                .insert(anchored.request_nonce.as_bytes(), sealed)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        if let Some(operation_id) = retire_destructive {
            txn.open_table(DESTRUCTIVE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?
                .remove(operation_id.as_bytes())
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        self.loaded_shelf_revision = Some(next_revision);
        self.loaded_shelf = Some(shelf.clone());
        Ok(())
    }

    /// Persists the exact signed destructive begin command before transmission.
    pub fn prepare_destructive(&self, operation: &PendingDestructiveOperation) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        operation.prepared_requests()?;
        let sealed = seal_destructive(&self.key, operation)?;
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let pending = {
            let table = txn
                .open_table(MUTATIONS)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            let mut pending = Vec::new();
            for row in table
                .iter()
                .map_err(|error| ClientError::LocalState(error.to_string()))?
            {
                let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
                let mutation = open_mutation(&self.key, value.value())?;
                if mutation.scope == operation.scope {
                    pending.push(mutation);
                }
            }
            pending
        };
        let valid_snapshot_handoff = match pending.as_slice() {
            [] => true,
            [mutation] => operation.follows_locally_anchored_snapshot(mutation)?,
            _ => false,
        };
        if !valid_snapshot_handoff {
            return Err(ClientError::LocalState(
                "a nonterminal Head mutation conflicts with this destructive operation".into(),
            ));
        }
        {
            let mut table = txn
                .open_table(DESTRUCTIVE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            for row in table
                .iter()
                .map_err(|error| ClientError::LocalState(error.to_string()))?
            {
                let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
                let existing = open_destructive(&self.key, value.value())?;
                if existing.scope == operation.scope
                    && existing.operation_id != operation.operation_id
                {
                    return Err(ClientError::LocalState(
                        "another destructive operation is already pending for this Drop".into(),
                    ));
                }
            }
            table
                .insert(operation.operation_id.as_bytes(), sealed.as_slice())
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
    }

    /// Anchors the exact terminal receipt and retires the request journal in
    /// one atomic database transaction.
    pub fn terminal_destructive(
        &mut self,
        operation: &PendingDestructiveOperation,
        receipt: &fubix_proto::wire::DestructiveReceipt,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<()> {
        self.terminal_operation(operation, receipt, None, profile, roots)
    }

    /// Anchors the authenticated compaction successor and receipt together in
    /// the Shelf before retiring the exact request journal.
    pub fn terminal_compaction(
        &mut self,
        operation: &PendingDestructiveOperation,
        receipt: &fubix_proto::wire::DestructiveReceipt,
        observation: &crate::AuthenticatedObservation,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<()> {
        self.terminal_operation(operation, receipt, Some(observation), profile, roots)
    }

    fn terminal_operation(
        &mut self,
        operation: &PendingDestructiveOperation,
        receipt: &fubix_proto::wire::DestructiveReceipt,
        observation: Option<&crate::AuthenticatedObservation>,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        operation.verify_terminal(receipt, observation)?;
        let capability = fubix_proto::capability::Capability::parse(&operation.capability)?;
        let mut shelf = match self.load_shelf(profile, roots.clone())? {
            Some(shelf) => shelf,
            None => Shelf::with_roots(profile, roots)?,
        };
        if let Some(observation) = observation {
            shelf.record_authenticated(observation, observation.observed_at)?;
        }
        shelf.anchor_destructive_receipt(operation.scope, &capability, *receipt)?;
        let sealed = crate::shelf::export(&shelf, &self.key)?;
        self.commit_shelf_revision(&shelf, &sealed, None, Some(operation.operation_id))
    }

    /// Every destructive operation without a durably anchored terminal receipt.
    pub fn pending_destructive(&self) -> Result<Vec<PendingDestructiveOperation>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let table = txn
            .open_table(DESTRUCTIVE)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let mut pending = Vec::new();
        for row in table
            .iter()
            .map_err(|error| ClientError::LocalState(error.to_string()))?
        {
            let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
            let operation = open_destructive(&self.key, value.value())?;
            operation.prepared_requests()?;
            pending.push(operation);
        }
        pending.sort_by_key(|operation| operation.operation_id);
        Ok(pending)
    }

    /// Every exact-successor intent that has not completed publication.
    pub fn pending_mutations(&self) -> Result<Vec<PendingMutation>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let table = txn
            .open_table(MUTATIONS)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let mut pending = Vec::new();
        for row in table
            .iter()
            .map_err(|error| ClientError::LocalState(error.to_string()))?
        {
            let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
            pending.push(open_mutation(&self.key, value.value())?);
        }
        pending.sort_by_key(|mutation| mutation.successor.generation);
        Ok(pending)
    }

    /// Removes one mutation only after its local/catalog durability work is done.
    pub fn complete_mutation(&self, nonce: RequestNonce) -> Result<()> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        txn.open_table(MUTATIONS)
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .remove(nonce.as_bytes())
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
    }

    /// The raw stored Shelf ciphertext, so a user can export what did not open.
    pub fn unreadable_shelf(&self) -> Result<Option<Vec<u8>>> {
        self.read(STATE, SHELF_KEY)
    }

    /// Discards unreadable Shelf state, clears all local journals, and clears
    /// the poison flag.
    ///
    /// Deliberately verbose, deliberately explicit, and never called
    /// automatically: this is the operation that destroys the ciphertext a user
    /// might still recover from.
    pub fn discard_unreadable_shelf(&mut self) -> Result<()> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let mut state = txn
                .open_table(STATE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            state
                .remove(SHELF_KEY)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            state
                .remove(SHELF_REVISION_KEY)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        clear_id_table(&txn, JOURNAL)?;
        clear_id_table(&txn, MUTATIONS)?;
        clear_id_table(&txn, DESTRUCTIVE)?;
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        self.poisoned = false;
        self.poison_reason = None;
        self.loaded_shelf = None;
        self.loaded_shelf_revision = Some(0);
        Ok(())
    }

    /// Explicitly discards one pending creation journal entry by ID.
    pub fn discard_pending_journal(&self, id: OperationId) -> Result<bool> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let removed = txn
            .open_table(JOURNAL)
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .remove(id.as_bytes())
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .is_some();
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(removed)
    }

    /// Explicitly discards one stuck pending mutation entry by request nonce.
    pub fn discard_pending_mutation(&self, nonce: RequestNonce) -> Result<bool> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let removed = txn
            .open_table(MUTATIONS)
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .remove(nonce.as_bytes())
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .is_some();
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(removed)
    }

    /// Explicitly discards one stuck pending destructive entry by operation ID.
    pub fn discard_pending_destructive(&self, operation_id: RequestNonce) -> Result<bool> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let removed = txn
            .open_table(DESTRUCTIVE)
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .remove(operation_id.as_bytes())
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .is_some();
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(removed)
    }

    /// Records the intent to perform a multi-object operation.
    pub fn begin(
        &self,
        operation: impl Into<String>,
        started_at: Timestamp,
    ) -> Result<JournalEntry> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        let entry = JournalEntry {
            id: OperationId::random()?,
            operation: operation.into(),
            phase: Phase::Intended,
            started_at,
            capability: None,
            locators: Vec::new(),
        };
        self.put_entry(&entry)?;
        Ok(entry)
    }

    /// Advances an operation to a later phase.
    pub fn advance(&self, entry: &mut JournalEntry, phase: Phase) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        entry.phase = entry.phase.max(phase);
        self.put_entry(entry)
    }

    /// Retires a finished operation.
    pub fn complete(&self, entry: &JournalEntry) -> Result<()> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let mut table = txn
                .open_table(JOURNAL)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            table
                .remove(entry.id.as_bytes())
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
    }

    /// Every operation that did not finish, oldest first.
    pub fn pending(&self) -> Result<Vec<JournalEntry>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let table = txn
            .open_table(JOURNAL)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let mut entries = Vec::new();
        for row in table
            .iter()
            .map_err(|error| ClientError::LocalState(error.to_string()))?
        {
            let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
            let plaintext = aead::open(
                &self.key,
                fubix_proto::labels::LOCAL_JOURNAL_AAD,
                value.value(),
            )
            .map_err(|_| ClientError::LocalState("journal entry did not decrypt".into()))?;
            let entry = JournalEntry::from_canonical(&plaintext)
                .map_err(|_| ClientError::LocalState("journal entry is malformed".into()))?;
            entries.push(entry);
        }
        entries.sort_by_key(|entry| entry.started_at);
        Ok(entries)
    }

    fn put_entry(&self, entry: &JournalEntry) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        let sealed = aead::seal(
            &self.key,
            fubix_proto::labels::LOCAL_JOURNAL_AAD,
            &entry.to_canonical(),
        )?;
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let mut table = txn
                .open_table(JOURNAL)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            table
                .insert(entry.id.as_bytes(), sealed.as_slice())
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
    }

    fn read(
        &self,
        table: TableDefinition<'static, &str, &[u8]>,
        key: &str,
    ) -> Result<Option<Vec<u8>>> {
        let txn = self
            .database
            .begin_read()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let table = txn
            .open_table(table)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        let stored = table
            .get(key)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(stored.map(|value| value.value().to_vec()))
    }
}

fn clear_id_table(
    txn: &redb::WriteTransaction,
    definition: TableDefinition<'static, &[u8; 16], &[u8]>,
) -> Result<()> {
    let mut table = txn
        .open_table(definition)
        .map_err(|error| ClientError::LocalState(error.to_string()))?;
    let keys: Vec<[u8; 16]> = table
        .iter()
        .map_err(|error| ClientError::LocalState(error.to_string()))?
        .map(|row| row.map(|(k, _)| *k.value()))
        .collect::<core::result::Result<_, _>>()
        .map_err(|error| ClientError::LocalState(error.to_string()))?;
    for key in &keys {
        table
            .remove(key)
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::capability::Capability;
    use fubix_proto::crypto::Digest;
    use fubix_proto::ids::RequestNonce;
    use fubix_proto::keys::{DropSecrets, RecoveryKey};
    use fubix_proto::objects::Checkpoint;
    use fubix_proto::suite::Version;

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

    fn store(directory: &tempfile::TempDir, byte: u8) -> LocalStore {
        LocalStore::open(
            &directory.path().join("state.redb"),
            SymmetricKey::new([byte; 32]),
        )
        .unwrap()
    }

    #[test]
    fn a_shelf_round_trips_through_local_state() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = store(&directory, 1);
        assert!(
            store
                .load_shelf(ShelfProfile::LocalOnly, None)
                .unwrap()
                .is_none()
        );

        let recovery = RecoveryKey::generate().unwrap();
        let shelf = Shelf::local_only(&recovery);
        store.save_shelf(&shelf).unwrap();

        let loaded = store
            .load_shelf(ShelfProfile::LocalOnly, None)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.len(), shelf.len());
        assert!(!store.is_poisoned());
    }

    #[test]
    fn one_writer_lease_spans_every_shared_local_handle() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.redb");
        let recovery = RecoveryKey::generate().unwrap();
        let roots = recovery.roots();
        let key = SymmetricKey::new([0x19; 32]);
        let journal = FileMutationJournal::new(
            path.clone(),
            key.clone(),
            ShelfProfile::LocalOnly,
            Some(roots),
        )
        .unwrap();
        let local = journal.local_store().unwrap();
        let error = LocalStore::open(&path, key.clone()).unwrap_err();
        assert!(matches!(
            error,
            ClientError::LocalState(message) if message.contains("already held by another writer")
        ));
        drop(local);
        assert!(LocalStore::open(&path, key.clone()).is_err());
        drop(journal);
        assert!(LocalStore::open(&path, key).is_ok());
    }

    #[test]
    fn shelf_revision_fences_a_stale_read_modify_write() {
        let directory = tempfile::tempdir().unwrap();
        let recovery = RecoveryKey::generate().unwrap();
        let mut store = store(&directory, 0x28);
        assert!(
            store
                .load_shelf(ShelfProfile::LocalOnly, None)
                .unwrap()
                .is_none()
        );

        // Model an independently committed writer revision between load and
        // save. The compare and increment occur in the same redb transaction.
        let txn = store.database.begin_write().unwrap();
        txn.open_table(STATE)
            .unwrap()
            .insert(SHELF_REVISION_KEY, 1_u64.to_be_bytes().as_slice())
            .unwrap();
        txn.commit().unwrap();

        let error = store.save_shelf(&Shelf::local_only(&recovery)).unwrap_err();
        assert!(matches!(
            error,
            ClientError::LocalState(message) if message.contains("stale local Shelf writer")
        ));
        assert!(store.unreadable_shelf().unwrap().is_none());
    }

    #[test]
    fn accepted_mutation_atomically_anchors_the_exact_successor() {
        let directory = tempfile::tempdir().unwrap();
        let recovery = RecoveryKey::generate().unwrap();
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let successor = Checkpoint {
            generation: 7,
            manifest_digest: Digest::from_bytes([0x31; 32]),
            authority_commitment: Digest::from_bytes([0x32; 32]),
            absolute_max_expiry: NOW.saturating_add(fubix_proto::time::MAX_LIFETIME),
            observed_at: NOW,
            witness_tree_heads: Vec::new(),
        };
        let predecessor = Checkpoint {
            generation: 6,
            manifest_digest: Digest::from_bytes([0x21; 32]),
            authority_commitment: Digest::from_bytes([0x22; 32]),
            absolute_max_expiry: successor.absolute_max_expiry,
            observed_at: NOW,
            witness_tree_heads: Vec::new(),
        };
        let mutation = PendingMutation::new(
            RequestNonce::from_bytes([0x33; 16]),
            "edit",
            &capability,
            Some(predecessor),
            successor.clone(),
            NOW.saturating_add(fubix_proto::time::Duration::from_days(30)),
            Vec::new(),
        );
        let mut store = store(&directory, 1);

        store.prepare_mutation(&mutation).unwrap();
        assert_eq!(
            store.pending_mutations().unwrap()[0].phase,
            MutationPhase::Prepared
        );
        let mut competing = mutation.clone();
        competing.request_nonce = RequestNonce::from_bytes([0x34; 16]);
        assert!(matches!(
            store.prepare_mutation(&competing),
            Err(ClientError::LocalState(message))
                if message.contains("already pending")
        ));
        store
            .anchor_mutation(&mutation, ShelfProfile::LocalOnly, Some(recovery.roots()))
            .unwrap();
        // A crash after the Shelf write but before journal cleanup re-enters the
        // same boundary. Exact-successor anchoring must be idempotent.
        store
            .anchor_mutation(&mutation, ShelfProfile::LocalOnly, Some(recovery.roots()))
            .unwrap();

        let pending = store.pending_mutations().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].phase, MutationPhase::LocallyAnchored);
        let shelf = store
            .load_shelf(ShelfProfile::LocalOnly, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            shelf.get(capability.scope).unwrap().checkpoint.as_ref(),
            Some(&successor)
        );

        store.complete_mutation(mutation.request_nonce).unwrap();
        assert!(store.pending_mutations().unwrap().is_empty());
    }

    /// §6.2.19: unreadable state must poison the store, not empty it.
    #[test]
    fn unreadable_shelf_state_fails_closed_and_blocks_writes() {
        let directory = tempfile::tempdir().unwrap();
        let recovery = RecoveryKey::generate().unwrap();
        {
            let mut store = store(&directory, 1);
            assert!(
                store
                    .load_shelf(ShelfProfile::LocalOnly, None)
                    .unwrap()
                    .is_none()
            );
            store.save_shelf(&Shelf::local_only(&recovery)).unwrap();
        }

        // A different key: present, and not openable.
        {
            let mut store = store(&directory, 2);
            let error = store.load_shelf(ShelfProfile::LocalOnly, None).unwrap_err();
            assert!(matches!(error, ClientError::ShelfCorrupt));
            assert!(store.is_poisoned());

            // Writes are refused while poisoned, so the ciphertext survives.
            assert!(matches!(
                store.save_shelf(&Shelf::local_only(&recovery)),
                Err(ClientError::ShelfCorrupt)
            ));
            let preserved = store.unreadable_shelf().unwrap().unwrap();
            assert!(!preserved.is_empty());
        }

        // The right key still opens it, because nothing overwrote it.
        {
            let mut original = self::store(&directory, 1);
            assert!(
                original
                    .load_shelf(ShelfProfile::LocalOnly, None)
                    .unwrap()
                    .is_some()
            );
        }

        // Discarding is explicit, and only then may the store be written.
        let mut store = store(&directory, 2);
        assert!(store.load_shelf(ShelfProfile::LocalOnly, None).is_err());
        store.discard_unreadable_shelf().unwrap();
        assert!(!store.is_poisoned());
        store.save_shelf(&Shelf::local_only(&recovery)).unwrap();
    }

    /// §6.2.29: an interrupted creation must remain visible and reachable.
    #[test]
    fn the_journal_surfaces_an_interrupted_operation() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, 1);
        assert!(store.pending().unwrap().is_empty());

        let mut entry = store.begin("create drop", NOW).unwrap();
        assert_eq!(entry.phase, Phase::Intended);
        entry.locators.push(Locator::from_bytes([1; 32]));
        store.advance(&mut entry, Phase::ObjectsWritten).unwrap();
        entry.capability = Some("v10/abc".into());
        store.advance(&mut entry, Phase::HeadWritten).unwrap();

        let pending = store.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].phase, Phase::HeadWritten);
        assert_eq!(pending[0].capability.as_deref(), Some("v10/abc"));
        assert!(pending[0].phase.left_something_reachable());
        assert!(pending[0].phase.recovery().contains("link is recorded"));

        store.complete(&entry).unwrap();
        assert!(store.pending().unwrap().is_empty());
    }

    #[test]
    fn journal_phases_only_move_forwards() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, 1);
        let mut entry = store.begin("create drop", NOW).unwrap();
        store.advance(&mut entry, Phase::HeadWritten).unwrap();
        store.advance(&mut entry, Phase::Intended).unwrap();
        assert_eq!(entry.phase, Phase::HeadWritten);
    }

    #[test]
    fn journal_entries_are_encrypted_at_rest() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory, 1);
        let mut entry = store.begin("create drop", NOW).unwrap();
        entry.capability = Some("v10/a-very-distinctive-capability".into());
        store.advance(&mut entry, Phase::HeadWritten).unwrap();
        drop(store);

        let raw = std::fs::read(directory.path().join("state.redb")).unwrap();
        assert!(
            !raw.windows(31)
                .any(|window| window == b"v10/a-very-distinctive-capabilit"),
            "a capability link appeared in plaintext on disk"
        );
    }

    #[test]
    fn every_phase_states_what_to_do_about_it() {
        for phase in [
            Phase::Intended,
            Phase::ObjectsWritten,
            Phase::HeadWritten,
            Phase::Recorded,
        ] {
            assert!(!phase.recovery().is_empty());
            assert_eq!(Phase::from_code(phase.code()), Some(phase));
        }
        assert!(!Phase::Intended.left_something_reachable());
        assert!(!Phase::ObjectsWritten.left_something_reachable());
        assert!(Phase::HeadWritten.left_something_reachable());
    }
}
