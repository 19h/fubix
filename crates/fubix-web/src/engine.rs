//! The browser engine: protocol state, operations, and their rendering.
//!
//! Everything here runs inside WebAssembly. The host holds no key, parses no
//! protocol object, and makes no decision; it moves bytes to and from the
//! service and paints what this module renders.
//!
//! That is not a stylistic preference. §19.1 requires that the key origin load no
//! third-party code and that content never be rendered in a way that can execute;
//! keeping the entire protocol on this side of the boundary means the host can be
//! audited as a renderer rather than as a cryptographic implementation. It does
//! **not** make the browser profile safe against a hostile origin — §5.1.3 is
//! unambiguous that nothing does — and [`Engine::honesty_statement`] says so
//! wherever this engine runs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use fubix_client::drop::DropOptions;
use fubix_client::session::Clock;
use fubix_client::shelf::Shelf;
use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
use fubix_client::transport::Transport;
use fubix_client::{
    ClientError, Drop, MutationJournal, PendingDestructiveOperation, PendingMutation, RevisionView,
    Session, ShelfProfile,
};
use fubix_proto::capability::Capability;
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::{SymmetricKey, hash};
use fubix_proto::ids::DropScope;
use fubix_proto::keys::{DropSecrets, PersistenceLevel, PersonaKeys, RecoveryKey};
use fubix_proto::objects::{AttributionMode, Document, Grant, HeadState, MediaKind};
use fubix_proto::recovery;
use fubix_proto::sigil::Sigil;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use fubix_proto::witness::{SubmitRequest, WitnessPolicy};

use crate::driver::{
    CLEAR_DESTRUCTIVE, CLEAR_MUTATIONS, DURABLE_DESTRUCTIVE, DURABLE_MUTATIONS, DURABLE_SHELF,
    Operation, StepTransport,
};
use crate::json::Json;

/// A protocol operation, as this engine runs it.
pub type EngineOperation = Operation<Result<OpOutput, ClientError>>;

/// What an operation produced.
#[derive(Debug)]
pub enum OpOutput {
    /// A Drop was created, opened, or edited.
    Drop(Box<DropSnapshot>),
    /// A Drop was removed from the service.
    Removed {
        /// Which Drop.
        scope: DropScope,
        /// Exact Shelf state (including its terminal Delete receipt) committed
        /// by the durable browser journal.
        durable_shelf: Option<Box<Shelf>>,
    },
    /// A Shelf was rebuilt from the Recovery Key.
    Recovered(Box<Shelf>),
    /// Catalog slots were published.
    Published {
        /// How many slots were written.
        slots: usize,
        /// The Shelf as it stands after publishing.
        shelf: Box<Shelf>,
    },
}

/// Everything the interface needs about one open Drop.
#[derive(Debug)]
pub struct DropSnapshot {
    /// The capability it was opened with.
    pub capability: Capability,
    /// The current Head.
    pub head: HeadState,
    /// Signed aggregate manifest digest for rollback checkpointing.
    pub head_manifest: fubix_proto::crypto::Digest,
    /// Reconstructed content, absent only on recovery views that deliberately
    /// skip semantic history authentication.
    pub document: Option<Document>,
    /// The revision timeline.
    pub history: Vec<RevisionView>,
    /// Opaque authorization-lineage proof for advancing a retained checkpoint.
    pub authenticated: fubix_client::AuthenticatedObservation,
    /// Exact Shelf state already committed by a recovery journal. This is not
    /// rendered; applying the operation must not overwrite it with a stale
    /// pre-reconciliation clone.
    durable_shelf: Option<Shelf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenAction {
    Read,
    Compact,
    Witness,
}

/// The browser engine.
pub struct Engine {
    origin: String,
    witness_policy: Option<WitnessPolicy>,
    recovery: Option<RecoveryKey>,
    shelf: Shelf,
    last_document: Option<Document>,
    pending_mutations: Arc<Mutex<Vec<PendingMutation>>>,
    pending_destructive: Arc<Mutex<Vec<PendingDestructiveOperation>>>,
    mutation_persistence_busy: Arc<AtomicBool>,
    now: Timestamp,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("origin", &self.origin)
            .field("has_recovery_key", &self.recovery.is_some())
            .field("drops", &self.shelf.len())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// Creates an engine for `origin`.
    pub fn new(origin: impl Into<String>, now: Timestamp) -> Self {
        Self {
            origin: origin.into(),
            witness_policy: None,
            recovery: None,
            shelf: Shelf::ephemeral(),
            last_document: None,
            pending_mutations: Arc::new(Mutex::new(Vec::new())),
            pending_destructive: Arc::new(Mutex::new(Vec::new())),
            mutation_persistence_busy: Arc::new(AtomicBool::new(false)),
            now,
        }
    }

    /// Updates the engine's clock.
    ///
    /// The host supplies the time because WebAssembly has no clock of its own.
    /// Assumption `A-08` already treats device time as untrusted, so nothing here
    /// depends on it being right: it is used to request an expiry, which the
    /// service clamps against its own clock, and to stamp a revision, which is
    /// labelled as client-asserted wherever it is shown.
    pub const fn set_time(&mut self, now: Timestamp) {
        self.now = now;
    }

    /// The engine's current time.
    pub const fn now(&self) -> Timestamp {
        self.now
    }

    /// The service origin.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether a Recovery Key has been supplied.
    pub const fn has_identity(&self) -> bool {
        self.recovery.is_some()
    }

    /// The Shelf.
    pub const fn shelf(&self) -> &Shelf {
        &self.shelf
    }

    /// Generates a Recovery Key and adopts the recoverable Shelf profile.
    pub fn generate_identity(&mut self) -> Result<String, ClientError> {
        let key = RecoveryKey::generate()?;
        let encoded = recovery::encode(&key);
        self.adopt(key);
        Ok(encoded)
    }

    /// Adopts an existing Recovery Key.
    pub fn import_identity(&mut self, text: &str) -> Result<(), ClientError> {
        let key =
            recovery::decode(text).map_err(|error| ClientError::Verification(error.to_string()))?;
        self.adopt(key);
        Ok(())
    }

    /// Validates an existing Recovery Key against any already-stored sealed
    /// Shelf and pending journals before adopting it. If decryption fails, the
    /// engine's current identity and Shelf state remain completely untouched.
    pub fn import_identity_checked(
        &mut self,
        text: &str,
        sealed_shelf: Option<&[u8]>,
        sealed_mutations: Option<&[u8]>,
        sealed_destructive: Option<&[u8]>,
    ) -> Result<(), ClientError> {
        let key =
            recovery::decode(text).map_err(|error| ClientError::Verification(error.to_string()))?;
        let state_key = PersistenceLevel::Reader.state_key(&key.roots().device_root);
        let shelf = match sealed_shelf {
            Some(bytes) if !bytes.is_empty() => fubix_client::shelf::import(
                bytes,
                &state_key,
                ShelfProfile::Recoverable,
                Some(key.roots()),
            )?,
            _ => Shelf::recoverable(&key),
        };
        let mutations = match sealed_mutations {
            Some(bytes) if !bytes.is_empty() => {
                fubix_client::mutation::import_pending(bytes, &state_key)?
            }
            _ => Vec::new(),
        };
        let destructive = match sealed_destructive {
            Some(bytes) if !bytes.is_empty() => {
                fubix_client::mutation::import_pending_destructive(bytes, &state_key)?
            }
            _ => Vec::new(),
        };
        self.recovery = Some(key);
        self.shelf = shelf;
        self.last_document = None;
        *self
            .pending_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = mutations;
        *self
            .pending_destructive
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = destructive;
        Ok(())
    }

    /// Raw bytes of a file in the most recently opened or created Drop.
    pub fn drop_file_bytes(&self, index: usize) -> Option<&[u8]> {
        self.last_document
            .as_ref()
            .and_then(|document| document.files.get(index))
            .map(|file| file.content.as_slice())
    }

    fn adopt(&mut self, key: RecoveryKey) {
        self.shelf = Shelf::recoverable(&key);
        self.last_document = None;
        self.pending_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.pending_destructive
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.recovery = Some(key);
    }

    /// Clears the in-memory copies of durable state while retaining the
    /// session-only Recovery Key. A tab calls this after acquiring the
    /// cross-tab writer lease, then reloads the authoritative IndexedDB state.
    pub fn reset_persistent_state(&mut self) {
        self.shelf = self
            .recovery
            .as_ref()
            .map_or_else(Shelf::ephemeral, Shelf::recoverable);
        self.pending_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.pending_destructive
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Forgets the Recovery Key and everything derived from it.
    pub fn forget_identity(&mut self) {
        self.recovery = None;
        self.shelf = Shelf::ephemeral();
        self.last_document = None;
        self.pending_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.pending_destructive
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// The Recovery Key in its checksummed form, for the reveal gate.
    pub fn recovery_text(&self) -> Option<String> {
        self.recovery.as_ref().map(recovery::encode_grouped)
    }

    /// A short local fingerprint of the Recovery Key.
    pub fn recovery_fingerprint(&self) -> Option<String> {
        self.recovery.as_ref().map(recovery::fingerprint)
    }

    /// The key under which local Shelf state is sealed for the host to store.
    fn state_key(&self) -> Option<SymmetricKey> {
        self.recovery
            .as_ref()
            .map(|key| PersistenceLevel::Reader.state_key(&key.roots().device_root))
    }

    /// Seals the Shelf so the host can persist it.
    ///
    /// The host stores ciphertext and nothing else. Browser storage is readable
    /// by anything running in this origin, which under §5.1.3 already includes
    /// any code the origin chooses to serve — sealing it does not fix that, and
    /// is still worth doing for every other way a browser profile leaks.
    pub fn export_shelf(&self) -> Option<Vec<u8>> {
        let key = self.state_key()?;
        fubix_client::shelf::export(&self.shelf, &key).ok()
    }

    /// Restores a sealed Shelf. Fails closed on anything that does not open.
    pub fn import_shelf(&mut self, sealed: &[u8]) -> Result<(), ClientError> {
        let key = self.state_key().ok_or(ClientError::Unauthorized)?;
        let roots = self.recovery.as_ref().map(RecoveryKey::roots);
        self.shelf = fubix_client::shelf::import(sealed, &key, ShelfProfile::Recoverable, roots)?;
        Ok(())
    }

    /// Merges an exported sealed Shelf backup without downgrading any existing
    /// local checkpoint, authority, or annotation.
    pub fn merge_shelf_backup(&mut self, sealed: &[u8]) -> Result<(), ClientError> {
        let key = self.state_key().ok_or(ClientError::Unauthorized)?;
        let roots = self.recovery.as_ref().map(RecoveryKey::roots);
        let backup = fubix_client::shelf::import(sealed, &key, ShelfProfile::Recoverable, roots)?;
        let mut merged = self.shelf.clone();
        for entry in backup.entries() {
            merged.merge_entry(entry.clone())?;
        }
        self.shelf = merged;
        Ok(())
    }

    /// Restores a crash-surviving exact-successor intent.
    pub fn import_pending_mutations(&mut self, sealed: &[u8]) -> Result<(), ClientError> {
        let key = self.state_key().ok_or(ClientError::Unauthorized)?;
        let pending = fubix_client::mutation::import_pending(sealed, &key)?;
        *self
            .pending_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = pending;
        Ok(())
    }

    /// Restores crash-surviving exact purge/delete requests.
    pub fn import_pending_destructive(&mut self, sealed: &[u8]) -> Result<(), ClientError> {
        let key = self.state_key().ok_or(ClientError::Unauthorized)?;
        let pending = fubix_client::mutation::import_pending_destructive(sealed, &key)?;
        *self
            .pending_destructive
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = pending;
        Ok(())
    }

    fn new_transport(&self) -> Arc<StepTransport> {
        Arc::new(StepTransport::new(self.origin.clone()))
    }

    fn browser_mutation_journal_with(
        &self,
        transport: &Arc<StepTransport>,
    ) -> Result<Arc<BrowserMutationJournal>, ClientError> {
        let key = self.state_key().ok_or_else(|| {
            ClientError::Verification(
                "protocol v10 requires a Recovery Key before browser mutation".into(),
            )
        })?;
        Ok(Arc::new(BrowserMutationJournal {
            transport: Arc::clone(transport),
            shelf: Mutex::new(self.shelf.clone()),
            pending: Arc::clone(&self.pending_mutations),
            pending_destructive: Arc::clone(&self.pending_destructive),
            persistence_busy: Arc::clone(&self.mutation_persistence_busy),
            key,
        }))
    }

    fn session_with(&self, transport: &Arc<StepTransport>) -> Session {
        let mut session = Session::new(Arc::clone(transport) as Arc<dyn Transport>)
            .with_clock(Clock::Fixed(self.now));
        if let Some(policy) = &self.witness_policy {
            for pin in policy.pinned() {
                session.add_witness_endpoint(
                    *pin,
                    Arc::clone(transport) as Arc<dyn Transport>,
                    format!(
                        "fubix-witness-range:{}",
                        data_encoding::HEXLOWER.encode(&pin.to_bytes())
                    ),
                );
            }
        }
        session
    }

    fn pending_for_scope(
        &self,
        scope: DropScope,
    ) -> Result<(Option<PendingMutation>, Option<PendingDestructiveOperation>), ClientError> {
        let pending: Vec<_> = self
            .pending_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|mutation| mutation.scope == scope)
            .cloned()
            .collect();
        if pending.len() > 1 {
            return Err(ClientError::LocalState(
                "multiple pending Head mutations exist for one Drop".into(),
            ));
        }
        let destructive: Vec<_> = self
            .pending_destructive
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|operation| operation.scope == scope)
            .cloned()
            .collect();
        if destructive.len() > 1 {
            return Err(ClientError::LocalState(
                "multiple destructive operations exist for one Drop".into(),
            ));
        }
        if !pending.is_empty() && !destructive.is_empty() {
            return Err(ClientError::LocalState(
                "Head and destructive journals coexist for one Drop".into(),
            ));
        }
        Ok((pending.into_iter().next(), destructive.into_iter().next()))
    }

    fn persona(&self, scope: DropScope) -> Result<PersonaKeys, ClientError> {
        match &self.recovery {
            Some(key) => Ok(key.roots().persona(scope)),
            None => PersonaKeys::generate().map_err(ClientError::from),
        }
    }

    /// Creates a Drop.
    pub fn create(
        &self,
        document: Document,
        lifetime: Duration,
        attribution: AttributionMode,
    ) -> Result<EngineOperation, ClientError> {
        let secrets = DropSecrets::generate()?;
        let persona = self.persona(secrets.scope)?;
        let transport = self.new_transport();
        let session = self.session_with(&transport);
        let options = DropOptions {
            attribution,
            lifetime: lifetime.min(MAX_LIFETIME),
            ..DropOptions::default()
        };
        let journal = self.browser_mutation_journal_with(&transport)?;
        let mutation_journal = Arc::clone(&journal) as Arc<dyn MutationJournal>;
        Ok(Operation::new(transport, async move {
            let drop = Drop::create_journaled(
                &session,
                secrets,
                persona,
                &document,
                options,
                mutation_journal,
            )
            .await?;
            let mut snapshot = snapshot(&drop)?;
            snapshot.durable_shelf = Some(
                journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            );
            Ok(OpOutput::Drop(Box::new(snapshot)))
        }))
    }

    /// Configure locally obtained pins for the installed client.
    pub fn set_witnesses(&mut self, keys: &[u8]) -> Result<(), ClientError> {
        if keys.len() != 64 {
            return Err(ClientError::Verification(
                "two witness keys required".into(),
            ));
        }
        let pins = keys
            .chunks_exact(32)
            .map(|key| {
                fubix_proto::VerifyingKey::from_bytes(
                    &key.try_into().map_err(|_| ClientError::Tampered)?,
                )
                .map_err(|_| ClientError::Tampered)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.witness_policy =
            Some(WitnessPolicy::hardened(pins, 2).map_err(|_| ClientError::Tampered)?);
        Ok(())
    }

    /// Submit and durably record receipts for an observed Head.
    pub fn sync_witnesses(&self, link: &str) -> Result<EngineOperation, ClientError> {
        Capability::parse(link)?.require(fubix_proto::rights::Rights::CONTROLLER)?;
        self.open_action(link, OpenAction::Witness)
    }

    /// Opens a Drop from a link.
    pub fn open(&self, link: &str) -> Result<EngineOperation, ClientError> {
        self.open_action(link, OpenAction::Read)
    }

    /// Atomically retains the current document and removes prior content history.
    pub fn compact_history(&self, link: &str) -> Result<EngineOperation, ClientError> {
        Capability::parse(link)?.require(fubix_proto::rights::Rights::CONTROLLER)?;
        self.open_action(link, OpenAction::Compact)
    }

    fn open_action(&self, link: &str, action: OpenAction) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let scope = capability.scope;
        let persona = self.persona(scope)?;
        let mut checkpoints: Vec<_> = self
            .shelf
            .get(scope)
            .and_then(|entry| entry.checkpoint.clone())
            .into_iter()
            .collect();
        let (pending, destructive) = self.pending_for_scope(scope)?;
        let transport = self.new_transport();
        let witness_policy = self.witness_policy.clone();
        let network = Arc::clone(&transport);
        let journal = (action != OpenAction::Read || pending.is_some() || destructive.is_some())
            .then(|| self.browser_mutation_journal_with(&transport))
            .transpose()?;
        let session = self.session_with(&transport);
        Ok(Operation::new(transport, async move {
            let mut already_compacted = false;
            if let Some(operation) = destructive {
                let recovery = Arc::clone(journal.as_ref().ok_or_else(|| {
                    ClientError::LocalState(
                        "destructive operation has no durability journal".into(),
                    )
                })?);
                Drop::reconcile_destructive(
                    &session,
                    &operation,
                    Arc::clone(&recovery) as Arc<dyn MutationJournal>,
                )
                .await?;
                if operation.operation == fubix_proto::wire::Operation::Delete {
                    return Err(ClientError::Unavailable);
                }
                already_compacted =
                    operation.operation == fubix_proto::wire::Operation::CompactHistory;
                checkpoints = recovery
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(scope)
                    .and_then(|entry| entry.checkpoint.clone())
                    .into_iter()
                    .collect();
            }
            let mutation_journal = journal
                .as_ref()
                .map(|journal| Arc::clone(journal) as Arc<dyn MutationJournal>);
            let mut drop = Drop::open_reconciling_mutation(
                &session,
                capability,
                persona,
                checkpoints,
                pending,
                mutation_journal,
            )
            .await?;
            if action == OpenAction::Compact && !already_compacted {
                let durable = journal.as_ref().ok_or_else(|| {
                    ClientError::LocalState("compaction has no durability journal".into())
                })?;
                drop.set_mutation_journal(durable.clone());
                drop.compact_history().await?;
            }
            if action == OpenAction::Witness {
                let policy = witness_policy
                    .as_ref()
                    .ok_or_else(|| ClientError::Verification("configure witness pins".into()))?;
                drop.set_mutation_journal(
                    journal
                        .as_ref()
                        .ok_or_else(|| ClientError::LocalState("missing witness journal".into()))?
                        .clone(),
                );
                sync_witnesses(&mut drop, policy, &network).await?;
            }
            let mut snapshot = snapshot(&drop)?;
            if let Some(journal) = journal {
                snapshot.durable_shelf = Some(
                    journal
                        .shelf
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone(),
                );
            }
            Ok(OpOutput::Drop(Box::new(snapshot)))
        }))
    }

    /// Appends a revision.
    pub fn edit(&self, link: &str, document: Document) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let scope = capability.scope;
        let persona = self.persona(scope)?;
        let mut checkpoints: Vec<_> = self
            .shelf
            .get(scope)
            .and_then(|entry| entry.checkpoint.clone())
            .into_iter()
            .collect();
        let (pending, destructive) = self.pending_for_scope(scope)?;
        let transport = self.new_transport();
        let journal = self.browser_mutation_journal_with(&transport)?;
        let session = self.session_with(&transport);
        Ok(Operation::new(transport, async move {
            if let Some(operation) = destructive {
                Drop::reconcile_destructive(
                    &session,
                    &operation,
                    Arc::clone(&journal) as Arc<dyn MutationJournal>,
                )
                .await?;
                if operation.operation == fubix_proto::wire::Operation::Delete {
                    return Err(ClientError::Unavailable);
                }
                checkpoints = journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(scope)
                    .and_then(|entry| entry.checkpoint.clone())
                    .into_iter()
                    .collect();
            }
            let mut drop = Drop::open_reconciling_mutation(
                &session,
                capability,
                persona,
                checkpoints,
                pending,
                Some(Arc::clone(&journal) as Arc<dyn MutationJournal>),
            )
            .await?;
            drop.set_mutation_journal(Arc::clone(&journal) as Arc<dyn MutationJournal>);
            drop.edit(&document).await?;
            let mut snapshot = snapshot(&drop)?;
            snapshot.durable_shelf = Some(
                journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            );
            Ok(OpOutput::Drop(Box::new(snapshot)))
        }))
    }

    /// Verifies and installs a completed countersigned Grant.
    pub fn install_grant(&self, link: &str, token: &str) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let scope = capability.scope;
        let grant = decode_grant_token(token)?;
        let persona = self.persona(scope)?;
        let mut checkpoints: Vec<_> = self
            .shelf
            .get(scope)
            .and_then(|entry| entry.checkpoint.clone())
            .into_iter()
            .collect();
        let (pending, destructive) = self.pending_for_scope(scope)?;
        let transport = self.new_transport();
        let journal = self.browser_mutation_journal_with(&transport)?;
        let session = self.session_with(&transport);
        Ok(Operation::new(transport, async move {
            if let Some(operation) = destructive {
                Drop::reconcile_destructive(
                    &session,
                    &operation,
                    Arc::clone(&journal) as Arc<dyn MutationJournal>,
                )
                .await?;
                if operation.operation == fubix_proto::wire::Operation::Delete {
                    return Err(ClientError::Unavailable);
                }
                checkpoints = journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(scope)
                    .and_then(|entry| entry.checkpoint.clone())
                    .into_iter()
                    .collect();
            }
            let mut drop = Drop::open_reconciling_mutation(
                &session,
                capability,
                persona,
                checkpoints,
                pending,
                Some(Arc::clone(&journal) as Arc<dyn MutationJournal>),
            )
            .await?;
            drop.set_mutation_journal(Arc::clone(&journal) as Arc<dyn MutationJournal>);
            drop.install_grant(&grant).await?;
            let mut snapshot = snapshot(&drop)?;
            snapshot.durable_shelf = Some(
                journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            );
            Ok(OpOutput::Drop(Box::new(snapshot)))
        }))
    }

    /// Removes a Drop from the service.
    pub fn remove(&self, link: &str) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let scope = capability.scope;
        let persona = self.persona(scope)?;
        let mut checkpoints: Vec<_> = self
            .shelf
            .get(scope)
            .and_then(|entry| entry.checkpoint.clone())
            .into_iter()
            .collect();
        let (pending, destructive) = self.pending_for_scope(scope)?;
        let transport = self.new_transport();
        let journal = self.browser_mutation_journal_with(&transport)?;
        let session = self.session_with(&transport);
        Ok(Operation::new(transport, async move {
            if let Some(operation) = destructive {
                Drop::reconcile_destructive(&session, &operation, journal.clone()).await?;
                if operation.operation == fubix_proto::wire::Operation::Delete {
                    let durable_shelf = Some(Box::new(
                        journal
                            .shelf
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone(),
                    ));
                    return Ok(OpOutput::Removed {
                        scope,
                        durable_shelf,
                    });
                }
                checkpoints = journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(scope)
                    .and_then(|entry| entry.checkpoint.clone())
                    .into_iter()
                    .collect();
            }
            if let Some(mutation) = pending {
                let mut drop = Drop::open_reconciling_mutation(
                    &session,
                    capability,
                    persona,
                    checkpoints,
                    Some(mutation),
                    Some(journal.clone()),
                )
                .await?;
                drop.set_mutation_journal(journal.clone());
                drop.delete().await?;
            } else {
                let mut drop =
                    Drop::open_for_deletion(&session, capability, persona, checkpoints).await?;
                drop.set_mutation_journal(journal.clone());
                drop.delete().await?;
            }
            journal.remove(scope).await?;
            let durable_shelf = Some(Box::new(
                journal
                    .shelf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ));
            Ok(OpOutput::Removed {
                scope,
                durable_shelf,
            })
        }))
    }

    /// Rebuilds the Shelf from the Recovery Key.
    pub fn recover_shelf(&self) -> Result<EngineOperation, ClientError> {
        let key = self.recovery.as_ref().ok_or(ClientError::Unauthorized)?;
        let recovery = RecoveryKey::from_secret(SymmetricKey::new(*key.expose()));
        let transport = self.new_transport();
        let session = self.session_with(&transport);
        let now = self.now;
        let mut retained = self.shelf.clone();
        Ok(Operation::new(transport, async move {
            let recovered = Shelf::recover(&session, &recovery, now)
                .await?
                .into_complete()?;
            retained
                .merge_recovered(&session, &recovered, &recovery, now)
                .await?;
            Ok(OpOutput::Recovered(Box::new(retained)))
        }))
    }

    /// Publishes changed catalog slots.
    ///
    /// The operation works on a clone and hands the result back, rather than
    /// borrowing the engine's own Shelf: a future that outlives a host call
    /// cannot hold a borrow, and taking the Shelf outright would leave the engine
    /// empty if the host abandoned the operation. Which slots are dirty is
    /// in-memory state, so it must travel with the clone — exporting and
    /// re-importing would silently publish nothing.
    pub fn publish_shelf(&self) -> Result<EngineOperation, ClientError> {
        if !self.has_identity() {
            return Err(ClientError::Unauthorized);
        }
        let mut shelf = self.shelf.clone();
        let transport = self.new_transport();
        let session = self.session_with(&transport);
        Ok(Operation::new(transport, async move {
            let slots = shelf.publish(&session).await?;
            Ok(OpOutput::Published {
                slots,
                shelf: Box::new(shelf),
            })
        }))
    }

    /// Applies an operation's side effects to the engine's own state.
    ///
    /// Kept out of the operations themselves so that a future never borrows the
    /// engine, which is what allows an operation to outlive a host call.
    pub fn apply(&mut self, output: &OpOutput) -> Result<(), ClientError> {
        match output {
            OpOutput::Drop(snapshot) => {
                if let Some(shelf) = &snapshot.durable_shelf {
                    self.shelf = shelf.clone();
                }
                self.shelf
                    .record_authenticated(&snapshot.authenticated, self.now)?;
                self.last_document.clone_from(&snapshot.document);
            }
            OpOutput::Removed {
                scope,
                durable_shelf,
            } => {
                if let Some(shelf) = durable_shelf {
                    self.shelf = (**shelf).clone();
                }
                self.shelf.forget(*scope);
                self.last_document = None;
            }
            OpOutput::Recovered(shelf) | OpOutput::Published { shelf, .. } => {
                self.shelf = (**shelf).clone();
            }
        }
        Ok(())
    }

    /// Renders an operation's result for the host.
    pub fn render(&self, output: &OpOutput) -> String {
        let mut json = Json::new();
        json.object().field("state", "done");
        match output {
            OpOutput::Drop(snapshot) => {
                json.key("drop");
                self.render_drop(&mut json, snapshot);
            }
            OpOutput::Removed { scope, .. } => {
                json.field("removed", &scope.to_base32());
            }
            OpOutput::Recovered(shelf) => {
                json.field_number("recovered", shelf.len() as u64);
                json.key("shelf");
                render_shelf(&mut json, shelf, self.now);
            }
            OpOutput::Published { slots, .. } => {
                json.field_number("published", *slots as u64);
            }
        }
        json.end_object();
        json.finish()
    }

    fn render_drop(&self, json: &mut Json, snapshot: &DropSnapshot) {
        json.object()
            .field("link", &snapshot.capability.to_link(&self.origin))
            .field(
                "readLink",
                &snapshot
                    .capability
                    .to_read_only(snapshot.head.key_epoch)
                    .map_or_else(
                        |_| String::new(),
                        |capability| capability.to_link(&self.origin),
                    ),
            )
            .field("scope", &snapshot.capability.scope.to_base32())
            .field("tier", snapshot.capability.tier().name())
            .field("rights", &snapshot.capability.rights.to_string())
            .field_number("generation", snapshot.head.generation)
            .field_number("expiry", snapshot.head.expiry.as_secs())
            .field_number("maximumExpiry", snapshot.head.absolute_max_expiry.as_secs())
            .field_bool("forked", snapshot.head.heads.len() > 1)
            .field("attribution", &snapshot.head.attribution.to_string());

        json.key("files").array();
        if let Some(document) = &snapshot.document {
            for file in &document.files {
                let (media_kind, label) = match &file.kind {
                    MediaKind::PlainText => ("plain", ""),
                    MediaKind::Markdown => ("markdown", ""),
                    MediaKind::Code { language } => ("code", language.as_str()),
                    MediaKind::Binary { media_type } => ("binary", media_type.as_str()),
                    _ => ("binary", ""),
                };
                json.object()
                    .field("name", &file.name)
                    .field("kind", &file.kind.to_string())
                    .field("mediaKind", media_kind)
                    .field("label", label)
                    .field_bool("renderable", file.kind.is_renderable())
                    .field_number("bytes", file.len() as u64)
                    .field_number("lines", file.line_count() as u64)
                    .field_option("text", file.as_text())
                    .end_object();
            }
        }
        json.end_array();
        json.field_option(
            "title",
            snapshot.document.as_ref().and_then(|d| d.title.as_deref()),
        );

        json.key("revisions").array();
        for view in &snapshot.history {
            render_revision(json, view);
        }
        json.end_array();

        let witnessed = self
            .witness_policy
            .as_ref()
            .and_then(|policy| snapshot.authenticated.witnessed_checkpoint(policy));
        json.field_number(
            "witnessedGeneration",
            witnessed.as_ref().map_or(0, |cp| cp.generation),
        );
        json.key("security");
        self.render_security(json, snapshot);
        json.end_object();
    }

    fn render_security(&self, json: &mut Json, snapshot: &DropSnapshot) {
        let state = SecurityState::of(
            &snapshot.capability,
            &snapshot.head,
            fubix_client::NetworkProfile::Direct,
            self.shelf.profile(),
            if self.witness_policy.is_some() {
                ClientIntegrity::InstalledExtension
            } else {
                ClientIntegrity::BrowserOrigin
            },
            self.witness_policy
                .as_ref()
                .and_then(|policy| {
                    let cp = snapshot.authenticated.witnessed_checkpoint(policy)?;
                    Some(WitnessState::IndependentQuorum {
                        tree_size: cp
                            .witness_tree_heads
                            .iter()
                            .map(|head| head.tree_size)
                            .min()?,
                        operators: u8::try_from(policy.pinned().len()).ok()?,
                        threshold: policy.quorum(),
                    })
                })
                .unwrap_or_else(|| {
                    self.shelf
                        .get(snapshot.capability.scope)
                        .and_then(|entry| entry.checkpoint.as_ref())
                        .map_or(WitnessState::None, |checkpoint| {
                            WitnessState::LocalCheckpoint {
                                generation: checkpoint.generation,
                                observed_at: checkpoint.observed_at,
                            }
                        })
                }),
        );
        json.object().key("rows").array();
        for row in state.rows() {
            json.object()
                .field("label", row.label)
                .field("value", &row.value)
                .field("detail", row.detail)
                .end_object();
        }
        json.end_array();
        json.field("honesty", state.honesty_statement());
        json.end_object();
    }

    /// The Shelf, rendered for the host.
    pub fn shelf_json(&self) -> String {
        let mut json = Json::new();
        render_shelf(&mut json, &self.shelf, self.now);
        json.finish()
    }

    /// A link's authority, without contacting the service.
    pub fn capability_json(&self, link: &str) -> Result<String, ClientError> {
        let capability = Capability::parse(link)?;
        let sigil = self
            .persona(capability.scope)
            .map(|persona| Sigil::from_persona(persona.public()));
        let mut json = Json::new();
        json.object()
            .field("scope", &capability.scope.to_base32())
            .field("tier", capability.tier().name())
            .field("rights", &capability.rights.to_string())
            .field_bool("complete", capability.content.is_complete())
            .field("residualRisk", Capability::residual_risk());
        match sigil {
            Ok(sigil) => {
                json.key("sigil")
                    .object()
                    .field("label", &sigil.alias())
                    .field("short", &sigil.short_fingerprint())
                    .field("fingerprint", &sigil.fingerprint())
                    .key("grid")
                    .array();
                for row in sigil.identicon() {
                    json.array();
                    for cell in row {
                        json.boolean(cell);
                    }
                    json.end_array();
                }
                json.end_array();
                let [red, green, blue] = sigil.colour();
                json.field("colour", &format!("#{red:02x}{green:02x}{blue:02x}"));
                json.end_object();
            }
            Err(_) => {
                json.key("sigil").null();
            }
        }
        json.end_object();
        Ok(json.finish())
    }

    /// The identity panel: whether there is a Recovery Key, and its fingerprint.
    pub fn identity_json(&self) -> String {
        let mut json = Json::new();
        json.object()
            .field_bool("present", self.has_identity())
            .field_option("fingerprint", self.recovery_fingerprint().as_deref())
            .field("profile", profile_name(self.shelf.profile()))
            .field("profileStatement", self.shelf.profile().statement())
            .field_number("recoveryScanSize", Shelf::recovery_scan_size())
            .end_object();
        json.finish()
    }

    /// The statement that must always be visible in a browser client.
    pub const fn honesty_statement() -> &'static str {
        "This page is served by the same operator that stores your Drops. An operator that is \
         compromised or compelled can serve you code that reveals your keys, and nothing in this \
         page can prevent that — use an independently obtained and verified native build if that \
         matters. The service also \
         sees when you connect and how large your objects are, and anyone you share a link with \
         keeps whatever they read."
    }
}

#[derive(Debug)]
struct BrowserMutationJournal {
    transport: Arc<StepTransport>,
    shelf: Mutex<Shelf>,
    pending: Arc<Mutex<Vec<PendingMutation>>>,
    pending_destructive: Arc<Mutex<Vec<PendingDestructiveOperation>>>,
    persistence_busy: Arc<AtomicBool>,
    key: SymmetricKey,
}

/// Fail-fast transaction lease spanning one complete host persistence round
/// trip.  Browser operations own independent journal handles, so the gate must
/// be shared rather than stored in a single handle.
struct PersistenceLease<'a>(&'a AtomicBool);

impl<'a> PersistenceLease<'a> {
    fn acquire(busy: &'a AtomicBool) -> fubix_client::Result<Self> {
        busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                ClientError::LocalState(
                    "another browser mutation persistence transaction is in progress".into(),
                )
            })?;
        Ok(Self(busy))
    }
}

impl std::ops::Drop for PersistenceLease<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl MutationJournal for BrowserMutationJournal {
    fn prepare<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            let _lease = PersistenceLease::acquire(&self.persistence_busy)?;
            if self
                .pending_destructive
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|operation| operation.scope == mutation.scope)
            {
                return Err(ClientError::LocalState(
                    "a destructive operation is pending for this Drop".into(),
                ));
            }
            let (before, next, sealed) = {
                let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                if pending.iter().any(|entry| {
                    entry.scope == mutation.scope && entry.request_nonce != mutation.request_nonce
                }) {
                    return Err(ClientError::LocalState(
                        "another Head mutation is already pending for this Drop".into(),
                    ));
                }
                let before = pending.clone();
                let mut next = before.clone();
                next.retain(|entry| entry.request_nonce != mutation.request_nonce);
                next.push(mutation.clone());
                let sealed = fubix_client::mutation::export_pending(&next, &self.key)?;
                (before, next, sealed)
            };
            self.transport
                .durable_write(DURABLE_MUTATIONS, sealed)
                .await?;
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if *pending != before {
                return Err(ClientError::LocalState(
                    "browser mutation state changed during durable preparation".into(),
                ));
            }
            *pending = next;
            Ok(())
        })
    }

    fn accepted<'a>(
        &'a self,
        mutation: &'a PendingMutation,
        observation: &'a fubix_client::AuthenticatedObservation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        self.accept_with(mutation, move |shelf| {
            shelf.anchor_reconciled_mutation(mutation, observation)
        })
    }

    fn prepare_destructive<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            let _lease = PersistenceLease::acquire(&self.persistence_busy)?;
            operation.prepared_requests()?;
            if self
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|mutation| mutation.scope == operation.scope)
            {
                return Err(ClientError::LocalState(
                    "a Head mutation is pending for this Drop".into(),
                ));
            }
            let (before, next, sealed) = {
                let pending = self
                    .pending_destructive
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if pending.iter().any(|entry| {
                    entry.scope == operation.scope && entry.operation_id != operation.operation_id
                }) {
                    return Err(ClientError::LocalState(
                        "another destructive operation is already pending for this Drop".into(),
                    ));
                }
                let before = pending.clone();
                let mut next = before.clone();
                next.retain(|entry| entry.operation_id != operation.operation_id);
                next.push(operation.clone());
                let sealed = fubix_client::mutation::export_pending_destructive(&next, &self.key)?;
                (before, next, sealed)
            };
            self.transport
                .durable_write(DURABLE_DESTRUCTIVE, sealed)
                .await?;
            let mut pending = self
                .pending_destructive
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *pending != before {
                return Err(ClientError::LocalState(
                    "browser destructive state changed during durable preparation".into(),
                ));
            }
            *pending = next;
            Ok(())
        })
    }

    fn terminal_destructive<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
        receipt: &'a fubix_proto::wire::DestructiveReceipt,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        self.terminal_operation(operation, receipt, None)
    }

    fn terminal_compaction<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
        receipt: &'a fubix_proto::wire::DestructiveReceipt,
        observation: &'a fubix_client::AuthenticatedObservation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        self.terminal_operation(operation, receipt, Some(observation))
    }
}

impl BrowserMutationJournal {
    fn terminal_operation<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
        receipt: &'a fubix_proto::wire::DestructiveReceipt,
        observation: Option<&'a fubix_client::AuthenticatedObservation>,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            let _lease = PersistenceLease::acquire(&self.persistence_busy)?;
            operation.verify_terminal(receipt, observation)?;
            let capability = Capability::parse(&operation.capability)?;
            let (next_shelf, sealed_shelf) = {
                let shelf = self.shelf.lock().unwrap_or_else(PoisonError::into_inner);
                let mut next = shelf.clone();
                if let Some(observation) = observation {
                    next.anchor_compaction(operation, *receipt, observation)?;
                } else {
                    next.anchor_destructive_receipt(operation.scope, &capability, *receipt)?;
                }
                let sealed = fubix_client::shelf::export(&next, &self.key)?;
                (next, sealed)
            };
            self.transport
                .durable_write(DURABLE_SHELF, sealed_shelf)
                .await?;
            *self.shelf.lock().unwrap_or_else(PoisonError::into_inner) = next_shelf;

            let (before, remaining, sealed) = {
                let pending = self
                    .pending_destructive
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let before = pending.clone();
                let mut remaining = before.clone();
                remaining.retain(|entry| entry.operation_id != operation.operation_id);
                let sealed = if remaining.is_empty() {
                    None
                } else {
                    Some(fubix_client::mutation::export_pending_destructive(
                        &remaining, &self.key,
                    )?)
                };
                (before, remaining, sealed)
            };
            match sealed {
                Some(sealed) => {
                    self.transport
                        .durable_write(DURABLE_DESTRUCTIVE, sealed)
                        .await?;
                }
                None => {
                    self.transport
                        .durable_write(CLEAR_DESTRUCTIVE, Vec::new())
                        .await?;
                }
            }
            let mut pending = self
                .pending_destructive
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *pending != before {
                return Err(ClientError::LocalState(
                    "browser destructive state changed during terminal anchoring".into(),
                ));
            }
            *pending = remaining;
            Ok(())
        })
    }

    fn accept_with<'a, F>(
        &'a self,
        mutation: &'a PendingMutation,
        anchor: F,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>>
    where
        F: FnOnce(&mut Shelf) -> fubix_client::Result<()> + 'a,
    {
        Box::pin(async move {
            let _lease = PersistenceLease::acquire(&self.persistence_busy)?;
            let (next_shelf, sealed_shelf) = {
                let shelf = self.shelf.lock().unwrap_or_else(PoisonError::into_inner);
                let mut next = shelf.clone();
                anchor(&mut next)?;
                let sealed = fubix_client::shelf::export(&next, &self.key)?;
                (next, sealed)
            };
            self.transport
                .durable_write(DURABLE_SHELF, sealed_shelf)
                .await?;
            {
                let mut shelf = self.shelf.lock().unwrap_or_else(PoisonError::into_inner);
                *shelf = next_shelf;
            }

            let (before_pending, remaining, sealed_remaining) = {
                let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                let before = pending.clone();
                let mut remaining = before.clone();
                remaining.retain(|entry| entry.request_nonce != mutation.request_nonce);
                let sealed = if remaining.is_empty() {
                    None
                } else {
                    Some(fubix_client::mutation::export_pending(
                        &remaining, &self.key,
                    )?)
                };
                (before, remaining, sealed)
            };
            match sealed_remaining {
                Some(sealed) => {
                    self.transport
                        .durable_write(DURABLE_MUTATIONS, sealed)
                        .await?;
                }
                None => {
                    self.transport
                        .durable_write(CLEAR_MUTATIONS, Vec::new())
                        .await?;
                }
            }
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if *pending != before_pending {
                return Err(ClientError::LocalState(
                    "browser mutation state changed during durable completion".into(),
                ));
            }
            *pending = remaining;
            Ok(())
        })
    }

    #[cfg(test)]
    fn accept_expected_successor<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        self.accept_with(mutation, move |shelf| shelf.anchor_mutation(mutation))
    }

    async fn remove(&self, scope: DropScope) -> fubix_client::Result<()> {
        let _lease = PersistenceLease::acquire(&self.persistence_busy)?;
        let (next_shelf, sealed_shelf) = {
            let shelf = self.shelf.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = shelf.clone();
            next.forget(scope);
            let sealed = fubix_client::shelf::export(&next, &self.key)?;
            (next, sealed)
        };
        self.transport
            .durable_write(DURABLE_SHELF, sealed_shelf)
            .await?;
        {
            let mut shelf = self.shelf.lock().unwrap_or_else(PoisonError::into_inner);
            *shelf = next_shelf;
        }
        let (before_pending, remaining, sealed_remaining) = {
            let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let before = pending.clone();
            let mut remaining = before.clone();
            remaining.retain(|entry| entry.scope != scope);
            let sealed = if remaining.is_empty() {
                None
            } else {
                Some(fubix_client::mutation::export_pending(
                    &remaining, &self.key,
                )?)
            };
            (before, remaining, sealed)
        };
        match sealed_remaining {
            Some(sealed) => {
                self.transport
                    .durable_write(DURABLE_MUTATIONS, sealed)
                    .await?;
            }
            None => {
                self.transport
                    .durable_write(CLEAR_MUTATIONS, Vec::new())
                    .await?;
            }
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if *pending != before_pending {
            return Err(ClientError::LocalState(
                "browser mutation state changed during durable removal completion".into(),
            ));
        }
        *pending = remaining;
        Ok(())
    }
}

fn render_revision(json: &mut Json, view: &RevisionView) {
    let audit = view.attribution == fubix_proto::objects::AttributionMode::Audit;
    json.object().field("hash", &view.hash.to_hex());
    if audit {
        json.key("sigil")
            .object()
            .field("label", &view.sigil.label())
            .field("alias", &view.sigil.alias())
            .field("fingerprint", &view.sigil.fingerprint())
            .key("grid")
            .array();
        for row in view.sigil.identicon() {
            json.array();
            for cell in row {
                json.boolean(cell);
            }
            json.end_array();
        }
        json.end_array();
        let [red, green, blue] = view.sigil.colour();
        json.field("colour", &format!("#{red:02x}{green:02x}{blue:02x}"))
            .end_object();
    } else {
        json.key("sigil").null();
    }
    json.field("attribution", &view.attribution.to_string())
        .field_number("clientTime", view.client_time().as_secs())
        .field_bool("attested", view.attested)
        .field_bool("head", view.is_head)
        .field_bool("merge", view.is_merge())
        .field_bool("hidden", view.hidden.is_some())
        .end_object();
}

async fn sync_witnesses(
    drop: &mut Drop<'_>,
    policy: &WitnessPolicy,
    network: &StepTransport,
) -> Result<(), ClientError> {
    let generation = drop.head().generation;
    if drop
        .witnessed_checkpoint(policy)
        .is_some_and(|cp| cp.generation.checked_add(1) == Some(generation))
    {
        return Ok(());
    }
    let manifest = drop.head_manifest()?;
    let mut receipts = Vec::new();
    for &pin in policy.pinned() {
        let prior = drop
            .head()
            .witnesses
            .iter()
            .find(|r| r.tree_head.witness == pin)
            .map(|r| &r.tree_head);
        let request = SubmitRequest {
            manifest_generation: generation,
            manifest_digest: manifest,
            prior_tree_size: prior.map(|h| h.tree_size),
        };
        let path = format!(
            "fubix-witness:{}",
            data_encoding::HEXLOWER.encode(&pin.to_bytes())
        );
        let raw = network.send(&path, request.to_canonical()).await?;
        let receipt = fubix_proto::objects::WitnessCheckpoint::from_canonical(&raw)
            .map_err(|_| ClientError::Tampered)?;
        if !receipt.verify_for(generation, manifest, pin, prior) {
            return Err(ClientError::Tampered);
        }
        receipts.push(receipt);
    }
    drop.record_witnesses(receipts).await
}

fn snapshot(drop: &Drop<'_>) -> Result<DropSnapshot, ClientError> {
    Ok(DropSnapshot {
        capability: drop.capability().clone(),
        head: drop.head().clone(),
        head_manifest: drop.head_manifest()?,
        document: drop.document().ok(),
        history: drop.history(),
        authenticated: drop.authenticated_observation()?,
        durable_shelf: None,
    })
}

fn decode_grant_token(text: &str) -> Result<Grant, ClientError> {
    const PREFIX: &str = "fbxgrt1";
    const CHECKSUM_LEN: usize = 4;
    let encoded = text.trim().strip_prefix(PREFIX).ok_or_else(|| {
        ClientError::Verification("a completed Grant token must start with `fbxgrt1`".into())
    })?;
    let raw = data_encoding::BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|_| ClientError::Verification("Grant token is not valid base64url".into()))?;
    let split = raw
        .len()
        .checked_sub(CHECKSUM_LEN)
        .ok_or_else(|| ClientError::Verification("Grant token is truncated".into()))?;
    let (body, checksum) = raw.split_at(split);
    let expected = hash::tagged(
        fubix_proto::labels::CLI_ENVELOPE_HASH,
        &[PREFIX.as_bytes(), body],
    );
    if checksum != &expected.as_bytes()[..CHECKSUM_LEN] {
        return Err(ClientError::Verification(
            "Grant token checksum does not match".into(),
        ));
    }
    Grant::from_canonical(body)
        .map_err(|_| ClientError::Verification("Grant token is malformed".into()))
}

fn render_shelf(json: &mut Json, shelf: &Shelf, now: Timestamp) {
    json.object()
        .field("profile", profile_name(shelf.profile()))
        .field("statement", shelf.profile().statement())
        .field_number("count", shelf.len() as u64)
        .key("drops")
        .array();
    for entry in shelf.entries() {
        let authority = entry.best_authority();
        json.object()
            .field("scope", &entry.scope.to_base32())
            .field_option("title", entry.title.as_deref())
            .field(
                "rights",
                &authority.map_or_else(String::new, |value| value.rights.to_string()),
            )
            .field(
                "tier",
                authority.map_or("none", |value| {
                    fubix_proto::capability::Tier::of(value.rights).name()
                }),
            )
            .field(
                "link",
                authority.map_or("", |value| value.capability.as_str()),
            )
            .field("freshness", entry.freshness.statement())
            .field_number("createdAt", entry.created_at.as_secs())
            .field_number("expiry", entry.expiry.as_secs())
            .field_number("maximumExpiry", entry.absolute_max_expiry.as_secs())
            .field_number("remaining", entry.time_remaining(now).as_secs())
            .end_object();
    }
    json.end_array().end_object();
}

const fn profile_name(profile: ShelfProfile) -> &'static str {
    match profile {
        ShelfProfile::Ephemeral => "ephemeral",
        ShelfProfile::LocalOnly => "local-only",
        ShelfProfile::Recoverable => "recoverable",
        _ => "unknown",
    }
}

/// Renders an error for the host.
pub fn render_error(error: &ClientError) -> String {
    let mut json = Json::new();
    json.object()
        .field("state", "error")
        .field("message", &error.to_string())
        .field_bool("retryable", error.is_retryable())
        .end_object();
    json.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::task::{Context, Poll, Waker};
    use fubix_client::transport::TransportError;
    use fubix_client::{DestructivePhase, MutationPhase};
    use fubix_proto::capability::Capability;
    use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey};
    use fubix_proto::ids::{DropScope, ROOT_GRANT_ID, RequestNonce, RevisionId};
    use fubix_proto::keys::{DropSecrets, RecoveryKey};
    use fubix_proto::objects::{AttributionMode, Checkpoint, PayloadKind, Revision, RevisionBody};
    use fubix_proto::suite::Version;

    fn revision_view(attribution: AttributionMode) -> RevisionView {
        let persona = SigningKey::from_seed(&SymmetricKey::new([0x41; 32]));
        let body = RevisionBody {
            version: Version::CURRENT,
            revision_id: RevisionId::from_bytes([0x42; 16]),
            parents: Vec::new(),
            key_epoch: 0,
            selection_lineage: 0,
            grant_id: ROOT_GRANT_ID,
            scope: DropScope::from_bytes([0x43; 16]),
            grant_commitment: Digest::from_bytes([0x44; 32]),
            parent_manifest: Digest::from_bytes([0x45; 32]),
            parent_generation: 1,
            persona: persona.verifying_key(),
            alias_version: 1,
            client_time: Timestamp::from_secs(1),
            payload_kind: PayloadKind::Snapshot,
            payload: Vec::new(),
            attachments: Vec::new(),
        };
        let revision = if attribution == AttributionMode::Audit {
            Revision::sign(body, &persona)
        } else {
            Revision::unattributed(body)
        };
        RevisionView {
            hash: revision.hash(),
            sigil: Sigil::from_persona(revision.body.persona),
            revision,
            attribution,
            attested: true,
            hidden: None,
            is_head: true,
        }
    }

    #[test]
    fn history_uses_each_audit_revision_sigil_and_none_in_unattributed_mode() {
        let audit = revision_view(AttributionMode::Audit);
        let mut json = Json::new();
        render_revision(&mut json, &audit);
        let rendered = json.finish();
        assert!(rendered.contains(&format!(r#""label":"{}""#, audit.sigil.label())));
        assert!(rendered.contains(r#""grid":["#));

        let unattributed = revision_view(AttributionMode::Unattributed);
        let mut json = Json::new();
        render_revision(&mut json, &unattributed);
        let rendered = json.finish();
        assert!(rendered.contains(r#""sigil":null"#));
        assert!(!rendered.contains("fingerprint"));
    }

    #[test]
    fn browser_mutation_waits_for_pending_then_shelf_then_clear_acknowledgements() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let pending = Arc::new(Mutex::new(Vec::new()));
        let recovery = RecoveryKey::generate().unwrap();
        let key = SymmetricKey::new([0x51; 32]);
        let journal = BrowserMutationJournal {
            transport: Arc::clone(&transport),
            shelf: Mutex::new(Shelf::local_only(&recovery)),
            pending: Arc::clone(&pending),
            pending_destructive: Arc::new(Mutex::new(Vec::new())),
            persistence_busy: Arc::new(AtomicBool::new(false)),
            key,
        };
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let successor = Checkpoint {
            generation: 2,
            manifest_digest: Digest::from_bytes([0x52; 32]),
            authority_commitment: Digest::from_bytes([0x53; 32]),
            absolute_max_expiry: Timestamp::from_secs(20_000_000),
            observed_at: Timestamp::from_secs(10_000_000),
            witness_tree_heads: Vec::new(),
        };
        let mutation = PendingMutation::new(
            RequestNonce::from_bytes([0x54; 16]),
            "edit",
            &capability,
            None,
            successor.clone(),
            Timestamp::from_secs(15_000_000),
            Vec::new(),
        );
        assert_eq!(mutation.phase, MutationPhase::Prepared);
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);

        let mut prepare = journal.prepare(&mutation);
        assert!(matches!(prepare.as_mut().poll(&mut context), Poll::Pending));
        let request = transport.take_requests().pop().unwrap();
        assert_eq!(request.path, DURABLE_MUTATIONS);
        assert!(pending.lock().unwrap().is_empty());
        let mut concurrent = journal.prepare(&mutation);
        assert!(matches!(
            concurrent.as_mut().poll(&mut context),
            Poll::Ready(Err(ClientError::LocalState(_)))
        ));
        drop(concurrent);
        assert!(transport.take_requests().is_empty());
        transport.deliver(request.id, Ok(Vec::new()));
        assert!(matches!(
            prepare.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
        drop(prepare);
        assert_eq!(pending.lock().unwrap().len(), 1);

        let mut accepted = journal.accept_expected_successor(&mutation);
        assert!(matches!(
            accepted.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let shelf_request = transport.take_requests().pop().unwrap();
        assert_eq!(shelf_request.path, DURABLE_SHELF);
        assert_eq!(pending.lock().unwrap().len(), 1);
        transport.deliver(shelf_request.id, Ok(Vec::new()));
        assert!(matches!(
            accepted.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let clear_request = transport.take_requests().pop().unwrap();
        assert_eq!(clear_request.path, CLEAR_MUTATIONS);
        transport.deliver(clear_request.id, Ok(Vec::new()));
        assert!(matches!(
            accepted.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
        drop(accepted);

        assert!(pending.lock().unwrap().is_empty());
        assert_eq!(
            journal
                .shelf
                .lock()
                .unwrap()
                .get(capability.scope)
                .unwrap()
                .checkpoint
                .as_ref(),
            Some(&successor)
        );
    }

    /// F10R-03: a failed host acknowledgement cannot commit staged in-memory
    /// journal state.  A durable Shelf acknowledgement may advance the Shelf,
    /// but a later clear failure must retain the prepared mutation for retry.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the crash-boundary regression drives each host acknowledgement separately"
    )]
    fn failed_browser_persistence_acknowledgements_leave_recoverable_state() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let pending = Arc::new(Mutex::new(Vec::new()));
        let recovery = RecoveryKey::generate().unwrap();
        let key = SymmetricKey::new([0x61; 32]);
        let journal = BrowserMutationJournal {
            transport: Arc::clone(&transport),
            shelf: Mutex::new(Shelf::local_only(&recovery)),
            pending: Arc::clone(&pending),
            pending_destructive: Arc::new(Mutex::new(Vec::new())),
            persistence_busy: Arc::new(AtomicBool::new(false)),
            key,
        };
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let successor = Checkpoint {
            generation: 2,
            manifest_digest: Digest::from_bytes([0x62; 32]),
            authority_commitment: Digest::from_bytes([0x63; 32]),
            absolute_max_expiry: Timestamp::from_secs(20_000_000),
            observed_at: Timestamp::from_secs(10_000_000),
            witness_tree_heads: Vec::new(),
        };
        let mutation = PendingMutation::new(
            RequestNonce::from_bytes([0x64; 16]),
            "edit",
            &capability,
            None,
            successor.clone(),
            Timestamp::from_secs(15_000_000),
            Vec::new(),
        );
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);

        let mut failed_prepare = journal.prepare(&mutation);
        assert!(matches!(
            failed_prepare.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let request = transport.take_requests().pop().unwrap();
        assert_eq!(request.path, DURABLE_MUTATIONS);
        assert!(pending.lock().unwrap().is_empty());
        transport.deliver(
            request.id,
            Err(TransportError::Unreachable(
                "injected durable prepare failure".into(),
            )),
        );
        assert!(matches!(
            failed_prepare.as_mut().poll(&mut context),
            Poll::Ready(Err(ClientError::Transport(_)))
        ));
        drop(failed_prepare);
        assert!(pending.lock().unwrap().is_empty());

        let mut prepare = journal.prepare(&mutation);
        assert!(matches!(prepare.as_mut().poll(&mut context), Poll::Pending));
        let request = transport.take_requests().pop().unwrap();
        transport.deliver(request.id, Ok(Vec::new()));
        assert!(matches!(
            prepare.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
        drop(prepare);
        assert_eq!(
            pending.lock().unwrap().as_slice(),
            core::slice::from_ref(&mutation)
        );

        let mut failed_anchor = journal.accept_expected_successor(&mutation);
        assert!(matches!(
            failed_anchor.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let request = transport.take_requests().pop().unwrap();
        assert_eq!(request.path, DURABLE_SHELF);
        assert!(
            journal
                .shelf
                .lock()
                .unwrap()
                .get(capability.scope)
                .is_none()
        );
        transport.deliver(
            request.id,
            Err(TransportError::Unreachable(
                "injected durable Shelf failure".into(),
            )),
        );
        assert!(matches!(
            failed_anchor.as_mut().poll(&mut context),
            Poll::Ready(Err(ClientError::Transport(_)))
        ));
        drop(failed_anchor);
        assert!(
            journal
                .shelf
                .lock()
                .unwrap()
                .get(capability.scope)
                .is_none()
        );
        assert_eq!(
            pending.lock().unwrap().as_slice(),
            core::slice::from_ref(&mutation)
        );

        let mut failed_clear = journal.accept_expected_successor(&mutation);
        assert!(matches!(
            failed_clear.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let shelf_request = transport.take_requests().pop().unwrap();
        transport.deliver(shelf_request.id, Ok(Vec::new()));
        assert!(matches!(
            failed_clear.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let clear_request = transport.take_requests().pop().unwrap();
        assert_eq!(clear_request.path, CLEAR_MUTATIONS);
        assert_eq!(
            pending.lock().unwrap().as_slice(),
            core::slice::from_ref(&mutation)
        );
        assert_eq!(
            journal
                .shelf
                .lock()
                .unwrap()
                .get(capability.scope)
                .unwrap()
                .checkpoint
                .as_ref(),
            Some(&successor)
        );
        transport.deliver(
            clear_request.id,
            Err(TransportError::Unreachable(
                "injected durable clear failure".into(),
            )),
        );
        assert!(matches!(
            failed_clear.as_mut().poll(&mut context),
            Poll::Ready(Err(ClientError::Transport(_)))
        ));
        drop(failed_clear);
        assert_eq!(
            pending.lock().unwrap().as_slice(),
            core::slice::from_ref(&mutation)
        );

        let mut accepted = journal.accept_expected_successor(&mutation);
        assert!(matches!(
            accepted.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let shelf_request = transport.take_requests().pop().unwrap();
        transport.deliver(shelf_request.id, Ok(Vec::new()));
        assert!(matches!(
            accepted.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let clear_request = transport.take_requests().pop().unwrap();
        transport.deliver(clear_request.id, Ok(Vec::new()));
        assert!(matches!(
            accepted.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
        assert!(pending.lock().unwrap().is_empty());
    }

    /// F10.1-03/F10.1-04: the browser acknowledges a terminal destructive
    /// operation only after the receipt-bearing Shelf is durable and the exact
    /// request journal is retired. A failed retirement leaves the journal
    /// replayable without losing the terminal rollback anchor.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the crash-boundary regression drives each host acknowledgement separately"
    )]
    fn browser_delete_anchors_terminal_receipt_before_retiring_its_journal() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let pending_destructive = Arc::new(Mutex::new(Vec::new()));
        let recovery = RecoveryKey::generate().unwrap();
        let key = SymmetricKey::new([0x71; 32]);
        let journal = BrowserMutationJournal {
            transport: Arc::clone(&transport),
            shelf: Mutex::new(Shelf::local_only(&recovery)),
            pending: Arc::new(Mutex::new(Vec::new())),
            pending_destructive: Arc::clone(&pending_destructive),
            persistence_busy: Arc::new(AtomicBool::new(false)),
            key,
        };
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let predecessor = Checkpoint {
            generation: 4,
            manifest_digest: Digest::from_bytes([0x72; 32]),
            authority_commitment: Digest::from_bytes([0x73; 32]),
            absolute_max_expiry: Timestamp::from_secs(20_000_000),
            observed_at: Timestamp::from_secs(10_000_000),
            witness_tree_heads: Vec::new(),
        };
        let session = Session::new(Arc::clone(&transport) as Arc<dyn Transport>);
        let prepared = session
            .prepare_destructive(
                fubix_proto::wire::Operation::Delete,
                capability.head_locator().unwrap(),
                Vec::new(),
                predecessor.generation,
                predecessor.manifest_digest,
                predecessor.absolute_max_expiry,
                &capability.signing_key().unwrap(),
                ROOT_GRANT_ID,
            )
            .unwrap();
        let operation = PendingDestructiveOperation {
            successor: None,
            operation_id: prepared.expected_receipt().manifest.operation_id,
            operation: fubix_proto::wire::Operation::Delete,
            scope: capability.scope,
            capability: capability.to_fragment(),
            predecessor,
            canonical_requests: prepared.canonical_requests(),
            expected_receipt: prepared.expected_receipt(),
            phase: DestructivePhase::Prepared,
        };
        let authoritative_receipt = fubix_proto::wire::DestructiveReceipt {
            target_count: 2,
            removed_count: 1,
            missing_count: 1,
            terminal_manifest: Digest::from_bytes([0x74; 32]),
            ..operation.expected_receipt
        };
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);

        let mut prepare = journal.prepare_destructive(&operation);
        assert!(matches!(prepare.as_mut().poll(&mut context), Poll::Pending));
        let write = transport.take_requests().pop().unwrap();
        assert_eq!(write.path, DURABLE_DESTRUCTIVE);
        assert!(pending_destructive.lock().unwrap().is_empty());
        transport.deliver(write.id, Ok(Vec::new()));
        assert!(matches!(
            prepare.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
        drop(prepare);
        assert_eq!(
            pending_destructive.lock().unwrap().as_slice(),
            core::slice::from_ref(&operation)
        );

        let mut failed_terminal = journal.terminal_destructive(&operation, &authoritative_receipt);
        assert!(matches!(
            failed_terminal.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let shelf_write = transport.take_requests().pop().unwrap();
        assert_eq!(shelf_write.path, DURABLE_SHELF);
        assert!(
            journal
                .shelf
                .lock()
                .unwrap()
                .destructive_receipt(capability.scope)
                .is_none()
        );
        transport.deliver(shelf_write.id, Ok(Vec::new()));
        assert!(matches!(
            failed_terminal.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let clear = transport.take_requests().pop().unwrap();
        assert_eq!(clear.path, CLEAR_DESTRUCTIVE);
        assert_eq!(
            journal
                .shelf
                .lock()
                .unwrap()
                .destructive_receipt(capability.scope),
            Some(&authoritative_receipt)
        );
        transport.deliver(
            clear.id,
            Err(TransportError::Unreachable(
                "injected destructive-journal retirement failure".into(),
            )),
        );
        assert!(matches!(
            failed_terminal.as_mut().poll(&mut context),
            Poll::Ready(Err(ClientError::Transport(_)))
        ));
        drop(failed_terminal);
        assert_eq!(
            pending_destructive.lock().unwrap().as_slice(),
            core::slice::from_ref(&operation)
        );

        let mut terminal = journal.terminal_destructive(&operation, &authoritative_receipt);
        assert!(matches!(
            terminal.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let shelf_write = transport.take_requests().pop().unwrap();
        transport.deliver(shelf_write.id, Ok(Vec::new()));
        assert!(matches!(
            terminal.as_mut().poll(&mut context),
            Poll::Pending
        ));
        let clear = transport.take_requests().pop().unwrap();
        transport.deliver(clear.id, Ok(Vec::new()));
        assert!(matches!(
            terminal.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
        assert!(pending_destructive.lock().unwrap().is_empty());
    }

    #[test]
    fn import_identity_checked_rejects_wrong_key_without_mutating_engine() {
        let mut engine = Engine::new("https://drop.example", Timestamp::from_secs(1_700_000_000));
        let original_key = engine.generate_identity().unwrap();
        let original_fp = engine.recovery_fingerprint().unwrap();
        let sealed_shelf = engine.export_shelf().unwrap();

        let other = RecoveryKey::generate().unwrap();
        let other_text = recovery::encode(&other);

        let err = engine
            .import_identity_checked(&other_text, Some(&sealed_shelf), None, None)
            .unwrap_err();
        assert!(matches!(err, ClientError::ShelfCorrupt));
        assert_eq!(
            engine.recovery_fingerprint().as_deref(),
            Some(original_fp.as_str())
        );

        // The real key opens the sealed Shelf cleanly.
        engine
            .import_identity_checked(&original_key, Some(&sealed_shelf), None, None)
            .unwrap();
        assert_eq!(
            engine.recovery_fingerprint().as_deref(),
            Some(original_fp.as_str())
        );
    }

    #[test]
    fn operations_use_isolated_transports_and_do_not_cross_deliver() {
        let mut engine = Engine::new("https://drop.example", Timestamp::from_secs(1_700_000_000));
        engine.generate_identity().unwrap();
        let secrets = DropSecrets::generate().unwrap();
        let link = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        )
        .to_link("https://drop.example");

        let mut op_a = engine.open(&link).unwrap();
        let mut op_b = engine.open(&link).unwrap();
        let Some(crate::driver::Step::Requests(req_a)) = op_a.step() else {
            panic!("op_a should request");
        };
        let Some(crate::driver::Step::Requests(req_b)) = op_b.step() else {
            panic!("op_b should request");
        };
        assert_eq!(req_a[0].id, 1);
        assert_eq!(req_b[0].id, 1);

        // Responding to op_a must not deliver to op_b.
        op_a.respond(req_a[0].id, Err(TransportError::Status(404)));
        assert!(
            op_b.step().is_none(),
            "op_b must still be awaiting its own response"
        );
        assert!(matches!(
            op_a.step(),
            Some(crate::driver::Step::Done(Err(ClientError::Transport(
                TransportError::Status(404)
            ))))
        ));
    }

    #[test]
    fn apply_removed_retains_terminal_delete_receipt_and_clears_last_document() {
        let mut engine = Engine::new("https://drop.example", Timestamp::from_secs(1_700_000_000));
        engine.generate_identity().unwrap();
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let mut shelf_with_receipt = engine.shelf().clone();
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let session = Session::new(transport as Arc<dyn Transport>);
        let prepared = session
            .prepare_destructive(
                fubix_proto::wire::Operation::Delete,
                capability.head_locator().unwrap(),
                Vec::new(),
                1,
                Digest::from_bytes([0x89; 32]),
                Timestamp::from_secs(1_700_100_000),
                &capability.signing_key().unwrap(),
                ROOT_GRANT_ID,
            )
            .unwrap();
        let receipt = fubix_proto::wire::DestructiveReceipt {
            target_count: 1,
            removed_count: 1,
            missing_count: 0,
            terminal_manifest: Digest::from_bytes([0x8b; 32]),
            ..prepared.expected_receipt()
        };
        shelf_with_receipt
            .anchor_destructive_receipt(capability.scope, &capability, receipt)
            .unwrap();

        engine
            .apply(&OpOutput::Removed {
                scope: capability.scope,
                durable_shelf: Some(Box::new(shelf_with_receipt)),
            })
            .unwrap();
        assert_eq!(
            engine.shelf().destructive_receipt(capability.scope),
            Some(&receipt)
        );
        assert!(engine.drop_file_bytes(0).is_none());
    }
}
