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

use std::path::{Path, PathBuf};

use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{SymmetricKey, aead};
use fubix_proto::ids::{Locator, OperationId, RequestNonce};
use fubix_proto::keys::RootKeys;
use fubix_proto::time::Timestamp;
use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};

use crate::error::{ClientError, Result};
use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
use crate::shelf::{Shelf, ShelfProfile};

/// Encrypted client state, keyed by a short name.
const STATE: TableDefinition<'static, &str, &[u8]> = TableDefinition::new("state");
/// Journal entries, keyed by operation identifier.
const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
/// Exact signed CAS requests and expected successors, keyed by request nonce.
const MUTATIONS: TableDefinition<'static, &[u8; 16], &[u8]> =
    TableDefinition::new("pending_mutations");

const SHELF_KEY: &str = "shelf";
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
}

impl FileMutationJournal {
    /// Describes the encrypted local state that must be updated around CAS.
    pub fn new(
        path: PathBuf,
        key: SymmetricKey,
        profile: ShelfProfile,
        roots: Option<RootKeys>,
    ) -> Self {
        Self {
            path,
            key,
            profile,
            roots,
        }
    }

    fn open(&self) -> Result<LocalStore> {
        LocalStore::open(&self.path, self.key.clone())
    }
}

impl MutationJournal for FileMutationJournal {
    fn prepare<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move { self.open()?.prepare_mutation(mutation) })
    }

    fn accepted<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move {
            self.open()?
                .anchor_mutation(mutation, self.profile, self.roots.clone())
        })
    }

    fn rejected<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
        Box::pin(async move { self.open()?.complete_mutation(mutation.request_nonce) })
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

impl LocalStore {
    /// Opens (or creates) a local store at `path`, encrypted under `key`.
    pub fn open(path: &Path, key: SymmetricKey) -> Result<Self> {
        let database =
            Database::create(path).map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let txn = database
                .begin_write()
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(STATE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(JOURNAL)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.open_table(MUTATIONS)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            txn.commit()
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        Ok(Self {
            database,
            key,
            poisoned: false,
        })
    }

    /// Whether the store refuses writes because its Shelf did not decrypt.
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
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
        let stored = self.read(STATE, SHELF_KEY)?;
        let Some(bytes) = stored else { return Ok(None) };
        if let Ok(shelf) = crate::shelf::import(&bytes, &self.key, profile, roots) {
            Ok(Some(shelf))
        } else {
            self.poisoned = true;
            Err(ClientError::ShelfCorrupt)
        }
    }

    /// Saves the Shelf, refusing while the store is poisoned.
    pub fn save_shelf(&self, shelf: &Shelf) -> Result<()> {
        if self.poisoned {
            return Err(ClientError::ShelfCorrupt);
        }
        let sealed = crate::shelf::export(shelf, &self.key)?;
        self.write(STATE, SHELF_KEY, &sealed)
    }

    /// Persists an exact expected successor before its CAS is sent.
    pub fn prepare_mutation(&self, mutation: &PendingMutation) -> Result<()> {
        let sealed = seal_mutation(&self.key, mutation)?;
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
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
        shelf.anchor_mutation(mutation)?;
        let shelf_sealed = crate::shelf::export(&shelf, &self.key)?;
        let mut anchored = mutation.clone();
        anchored.phase = MutationPhase::LocallyAnchored;
        let mutation_sealed = seal_mutation(&self.key, &anchored)?;
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        txn.open_table(STATE)
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .insert(SHELF_KEY, shelf_sealed.as_slice())
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        txn.open_table(MUTATIONS)
            .map_err(|error| ClientError::LocalState(error.to_string()))?
            .insert(
                anchored.request_nonce.as_bytes(),
                mutation_sealed.as_slice(),
            )
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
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

    /// Discards unreadable Shelf state and clears the poison.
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
            let mut table = txn
                .open_table(STATE)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            table
                .remove(SHELF_KEY)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        self.poisoned = false;
        Ok(())
    }

    /// Records the intent to perform a multi-object operation.
    pub fn begin(
        &self,
        operation: impl Into<String>,
        started_at: Timestamp,
    ) -> Result<JournalEntry> {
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

    fn write(
        &self,
        table: TableDefinition<'static, &str, &[u8]>,
        key: &str,
        value: &[u8],
    ) -> Result<()> {
        let txn = self
            .database
            .begin_write()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        {
            let mut table = txn
                .open_table(table)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
            table
                .insert(key, value)
                .map_err(|error| ClientError::LocalState(error.to_string()))?;
        }
        txn.commit()
            .map_err(|error| ClientError::LocalState(error.to_string()))?;
        Ok(())
    }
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
            let store = store(&directory, 1);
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
