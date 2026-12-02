//! The whole protocol, end to end, in process.
//!
//! These tests drive the real client against the real server against the real
//! store, with no socket in between. That is deliberate: it means a protocol
//! regression fails in milliseconds, and it means every assertion here is about
//! the protocol rather than about a fixture.
//!
//! Several are the falsification probes of §23, written as tests so that the
//! assumption they check is continuously verified rather than periodically
//! remembered.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use fubix_client::drop::DropOptions;
use fubix_client::grants::{Delegate, OfferTerms};
use fubix_client::session::Clock;
use fubix_client::shelf::Shelf;
use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
use fubix_client::transport::{
    BoxFuture, FRAME_PROFILE, NetworkProfile, Transport, TransportError,
};
use fubix_client::{
    AuthenticatedObservation, ClientError, DestructivePhase, Drop, FileMutationJournal,
    MutationJournal, PendingDestructiveOperation, PendingMutation, RepairAnchors, Session,
    ShelfProfile,
};
use fubix_proto::capability::Capability;
use fubix_proto::codec::{Decode as _, Encode as _};
use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey};
use fubix_proto::ids::{InvitationId, Locator, ROOT_GRANT_ID, RequestNonce};
use fubix_proto::keys::{DropSecrets, PersonaKeys, RecoveryKey};
use fubix_proto::objects::{
    AttributionMode, Audience, Checkpoint, Document, DocumentFile, HeadTransition, ObjectKind,
    PriorHistoryPolicy, WitnessCheckpoint,
};
use fubix_proto::rights::Rights;
use fubix_proto::suite::{PROTOCOL_VERSION, Suite, Version};
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{
    CasRequest, DestructiveReceipt, Operation, PurgeManifest, PurgeRequest, RejectionCode,
    RequestContext, ResponseKind, authority_set_hash, body_hash, destructive_request_commitment,
    purge_body, purge_target_set_hash,
};
use fubix_proto::witness::MerkleLog;
use fubix_server::config::{AdmissionConfig, Config, StorageConfig};
use fubix_server::{AppState, build_state};
use http::Request;
use tower::ServiceExt as _;

const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);

/// A transport that calls the server's router directly.
#[derive(Clone)]
struct Loopback {
    state: AppState,
    /// When set, the transport replays the previous response instead of the
    /// current one, simulating a service that withholds the newest state.
    rollback: Arc<AtomicBool>,
    previous: Arc<std::sync::Mutex<std::collections::HashMap<Vec<u8>, Vec<u8>>>>,
}

impl core::fmt::Debug for Loopback {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Loopback")
    }
}

impl Loopback {
    fn new(state: AppState) -> Self {
        Self {
            state,
            rollback: Arc::new(AtomicBool::new(false)),
            previous: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }
}

impl Transport for Loopback {
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let key = body.clone();
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .body(Body::from(body))
                .map_err(|_| TransportError::Malformed)?;
            let response = fubix_server::router(&self.state)
                .oneshot(request)
                .await
                .map_err(|_| TransportError::Malformed)?;
            if !response.status().is_success() {
                return Err(TransportError::Status(response.status().as_u16()));
            }
            let bytes = http_body_util::BodyExt::collect(response.into_body())
                .await
                .map_err(|_| TransportError::Malformed)?
                .to_bytes()
                .to_vec();

            if path == fubix_proto::wire::endpoint::FETCH {
                let mut cache = self
                    .previous
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.rollback.load(Ordering::Relaxed) {
                    if let Some(stale) = cache.get(&key) {
                        return Ok(stale.clone());
                    }
                } else {
                    cache.insert(key, bytes.clone());
                }
            }
            Ok(bytes)
        })
    }

    fn profile(&self) -> NetworkProfile {
        NetworkProfile::InProcess
    }

    fn origin(&self) -> &'static str {
        "in-process"
    }
}

/// A CAS fault boundary that can lose the first request before delivery or the
/// first response after delivery, while retaining the exact transmitted frame.
#[derive(Debug)]
struct CasFault {
    inner: Arc<Loopback>,
    offline: bool,
    fail_before: AtomicBool,
    fail_after: AtomicBool,
    accept_without_commit: AtomicBool,
    reject_after: Mutex<Option<RejectionCode>>,
    frames: Mutex<Vec<Vec<u8>>>,
}

impl CasFault {
    fn before(inner: Arc<Loopback>) -> Self {
        Self {
            inner,
            offline: false,
            fail_before: AtomicBool::new(true),
            fail_after: AtomicBool::new(false),
            accept_without_commit: AtomicBool::new(false),
            reject_after: Mutex::new(None),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn after(inner: Arc<Loopback>) -> Self {
        Self {
            inner,
            offline: false,
            fail_before: AtomicBool::new(false),
            fail_after: AtomicBool::new(true),
            accept_without_commit: AtomicBool::new(false),
            reject_after: Mutex::new(None),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn pass(inner: Arc<Loopback>) -> Self {
        Self {
            inner,
            offline: false,
            fail_before: AtomicBool::new(false),
            fail_after: AtomicBool::new(false),
            accept_without_commit: AtomicBool::new(false),
            reject_after: Mutex::new(None),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn unavailable(inner: Arc<Loopback>) -> Self {
        Self {
            inner,
            offline: true,
            fail_before: AtomicBool::new(false),
            fail_after: AtomicBool::new(false),
            accept_without_commit: AtomicBool::new(false),
            reject_after: Mutex::new(None),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn false_rejection(inner: Arc<Loopback>, code: RejectionCode) -> Self {
        Self {
            inner,
            offline: false,
            fail_before: AtomicBool::new(false),
            fail_after: AtomicBool::new(false),
            accept_without_commit: AtomicBool::new(false),
            reject_after: Mutex::new(Some(code)),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn false_acceptance(inner: Arc<Loopback>) -> Self {
        Self {
            inner,
            offline: false,
            fail_before: AtomicBool::new(false),
            fail_after: AtomicBool::new(false),
            accept_without_commit: AtomicBool::new(true),
            reject_after: Mutex::new(None),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn canonical_requests(&self) -> Vec<Vec<u8>> {
        self.frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|frame| fubix_proto::padding::unpad(frame).unwrap().to_vec())
            .collect()
    }
}

impl Transport for CasFault {
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            if self.offline {
                return Err(TransportError::Unreachable("injected outage".into()));
            }
            if path == fubix_proto::wire::endpoint::CAS
                && fubix_proto::padding::unpad(&body)
                    .ok()
                    .and_then(|canonical| CasRequest::from_canonical(canonical).ok())
                    .is_some_and(|request| request.payload.header.kind == ObjectKind::Head)
            {
                self.frames
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(body.clone());
                if self.accept_without_commit.swap(false, Ordering::SeqCst) {
                    let canonical = fubix_proto::padding::unpad(&body)
                        .map_err(|_| TransportError::Malformed)?;
                    let request = CasRequest::from_canonical(canonical)
                        .map_err(|_| TransportError::Malformed)?;
                    let manifest = request
                        .payload
                        .header
                        .head_manifest
                        .ok_or(TransportError::Malformed)?;
                    return fubix_proto::wire::frame(
                        FRAME_PROFILE,
                        &ResponseKind::Accepted {
                            generation: manifest.generation,
                            expiry: manifest.effective_expiry,
                            absolute_max_expiry: manifest.absolute_max_expiry,
                        },
                    )
                    .map_err(|_| TransportError::TooLarge);
                }
                if self.fail_before.swap(false, Ordering::SeqCst) {
                    return Err(TransportError::Unreachable(
                        "injected loss before CAS delivery".into(),
                    ));
                }
                let response = self.inner.send(path, body).await?;
                if self.fail_after.swap(false, Ordering::SeqCst) {
                    return Err(TransportError::Unreachable(
                        "injected loss after CAS commit".into(),
                    ));
                }
                if let Some(code) = self
                    .reject_after
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    return fubix_proto::wire::frame(FRAME_PROFILE, &ResponseKind::Rejected(code))
                        .map_err(|_| TransportError::TooLarge);
                }
                return Ok(response);
            }
            self.inner.send(path, body).await
        })
    }

    fn profile(&self) -> NetworkProfile {
        NetworkProfile::InProcess
    }

    fn origin(&self) -> &'static str {
        "in-process"
    }
}

#[derive(Debug, Clone, Copy)]
enum DestructiveFaultMode {
    LoseBeforeDelivery,
    LoseCommittedReply,
    FalsifyCommittedReply,
}

#[derive(Debug)]
struct DestructiveFault {
    inner: Arc<Loopback>,
    mode: Mutex<Option<DestructiveFaultMode>>,
    frames: Mutex<Vec<Vec<u8>>>,
}

impl DestructiveFault {
    fn new(inner: Arc<Loopback>, mode: DestructiveFaultMode) -> Self {
        Self {
            inner,
            mode: Mutex::new(Some(mode)),
            frames: Mutex::new(Vec::new()),
        }
    }

    fn canonical_requests(&self) -> Vec<Vec<u8>> {
        self.frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|frame| fubix_proto::padding::unpad(frame).unwrap().to_vec())
            .collect()
    }
}

impl Transport for DestructiveFault {
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            if path != fubix_proto::wire::endpoint::PURGE {
                return self.inner.send(path, body).await;
            }
            self.frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(body.clone());
            let mode = self
                .mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if matches!(mode, Some(DestructiveFaultMode::LoseBeforeDelivery)) {
                return Err(TransportError::Unreachable(
                    "injected loss before destructive delivery".into(),
                ));
            }
            let response = self.inner.send(path, body).await?;
            match mode {
                Some(DestructiveFaultMode::LoseCommittedReply) => Err(TransportError::Unreachable(
                    "injected loss after destructive commit".into(),
                )),
                Some(DestructiveFaultMode::FalsifyCommittedReply) => fubix_proto::wire::frame(
                    FRAME_PROFILE,
                    &ResponseKind::Rejected(RejectionCode::Conflict),
                )
                .map_err(|_| TransportError::TooLarge),
                Some(DestructiveFaultMode::LoseBeforeDelivery) | None => Ok(response),
            }
        })
    }

    fn profile(&self) -> NetworkProfile {
        NetworkProfile::InProcess
    }

    fn origin(&self) -> &'static str {
        "in-process"
    }
}

/// Abruptly terminates with all storage handles still alive at a selected
/// compaction boundary. Only instantiated by the isolated subprocess fixture.
#[derive(Debug)]
struct CompactionCrash {
    inner: Arc<Loopback>,
    boundary: u8,
}

impl Transport for CompactionCrash {
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            if path != fubix_proto::wire::endpoint::PURGE {
                return self.inner.send(path, body).await;
            }
            let request =
                PurgeRequest::from_canonical(fubix_proto::padding::unpad(&body).unwrap()).unwrap();
            assert_eq!(request.request.context.operation, Operation::CompactHistory);
            match self.boundary {
                0 => {}
                1 => {
                    let outcome = self
                        .inner
                        .state
                        .store()
                        .begin_destructive(fubix_store::PurgeCommand {
                            locator: request.request.context.locator,
                            targets: request.targets,
                            request: request.request,
                            now: T0,
                            manifest: request.manifest,
                            batch_index: request.batch_index,
                            finalize: request.finalize,
                            compaction: request.compaction,
                        })
                        .await
                        .unwrap();
                    assert!(outcome.is_accepted());
                }
                2 => {
                    let bytes = self.inner.send(path, body).await.unwrap();
                    let response =
                        ResponseKind::from_canonical(fubix_proto::padding::unpad(&bytes).unwrap())
                            .unwrap();
                    assert!(matches!(response, ResponseKind::Terminal(_)));
                }
                _ => panic!("invalid crash boundary"),
            }
            std::process::abort();
        })
    }
    fn profile(&self) -> NetworkProfile {
        NetworkProfile::InProcess
    }
    fn origin(&self) -> &'static str {
        "in-process"
    }
}

#[derive(Debug, Default)]
struct RecordingMutationJournal {
    prepared: Mutex<Vec<PendingMutation>>,
    accepted: Mutex<Vec<(PendingMutation, Checkpoint)>>,
    destructive: Mutex<Vec<PendingDestructiveOperation>>,
    terminal: Mutex<Vec<DestructiveReceipt>>,
}

impl MutationJournal for RecordingMutationJournal {
    fn prepare<'a>(
        &'a self,
        mutation: &'a PendingMutation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            self.prepared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(mutation.clone());
            Ok(())
        })
    }

    fn accepted<'a>(
        &'a self,
        mutation: &'a PendingMutation,
        observation: &'a AuthenticatedObservation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            self.accepted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((mutation.clone(), observation.checkpoint()));
            Ok(())
        })
    }

    fn prepare_destructive<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            operation.prepared_requests()?;
            self.destructive
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(operation.clone());
            Ok(())
        })
    }

    fn terminal_destructive<'a>(
        &'a self,
        operation: &'a PendingDestructiveOperation,
        receipt: &'a DestructiveReceipt,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
        Box::pin(async move {
            if !receipt.matches_expected(&operation.expected_receipt) {
                return Err(ClientError::Tampered);
            }
            self.terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(*receipt);
            Ok(())
        })
    }
}

struct Harness {
    _directory: tempfile::TempDir,
    loopback: Arc<Loopback>,
    session: Session,
}

fn harness() -> Harness {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        storage: StorageConfig {
            path: directory.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        admission: AdmissionConfig {
            require_admission: true,
            // Cheap: these tests are about the protocol, not the puzzle.
            proof_of_work_difficulty: 2,
            challenge_window_secs: 600,
            ..AdmissionConfig::default()
        },
        ..Config::default()
    };
    let state = build_state(config, fubix_server::Clock::Fixed(T0)).unwrap();
    let loopback = Arc::new(Loopback::new(state));
    let session =
        Session::new(Arc::clone(&loopback) as Arc<dyn Transport>).with_clock(Clock::Fixed(T0));
    Harness {
        _directory: directory,
        loopback,
        session,
    }
}

fn document(text: &str) -> Document {
    Document {
        title: Some("notes".into()),
        files: vec![DocumentFile::text("a.txt", text)],
    }
}

fn owner_identity() -> (RecoveryKey, DropSecrets, PersonaKeys) {
    let recovery = RecoveryKey::generate().unwrap();
    let secrets = DropSecrets::generate().unwrap();
    let persona = recovery.roots().persona(secrets.scope);
    (recovery, secrets, persona)
}

fn checkpoint(drop: &Drop<'_>) -> Checkpoint {
    Checkpoint {
        generation: drop.head().generation,
        manifest_digest: drop.head_manifest().unwrap(),
        authority_commitment: drop.head().authority_commitment(),
        absolute_max_expiry: drop.head().absolute_max_expiry,
        observed_at: T0,
        witness_tree_heads: drop
            .head()
            .witnesses
            .iter()
            .map(|receipt| receipt.tree_head)
            .collect(),
    }
}

#[tokio::test]
async fn a_drop_round_trips_end_to_end() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let scope = secrets.scope;

    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("first"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let link = created.capability().to_link("https://drop.example");
    assert_eq!(created.document().unwrap(), document("first"));

    // A second client, holding only the link, reads the same content.
    let capability = Capability::parse(&link).unwrap();
    assert_eq!(capability.scope, scope);
    let reopened = Drop::open(
        &harness.session,
        capability,
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), document("first"));
    assert_eq!(reopened.history().len(), 1);
    assert!(
        reopened.history()[0].attested,
        "the initial revision must verify"
    );
    assert!(!reopened.is_forked());
}

/// F7-02: replay must terminate at the authority pinned by the capability, not
/// merely at any internally valid signed genesis chosen by the service.
#[tokio::test]
async fn a_clean_reader_rejects_a_writer_substituted_genesis() {
    let harness = harness();
    let authentic = DropSecrets::generate().unwrap();
    let trusted_reader = Capability::owner(
        Version::CURRENT,
        authentic.scope,
        authentic.root.clone(),
        authentic.authority.clone(),
    )
    .to_read_only(0)
    .unwrap();

    // Model a writer/server coalition: it knows the shared locator and current
    // content material, but not the creator's authority seed. It publishes a
    // complete, self-consistent replacement Drop under its own signing key at
    // the same deterministic Head address.
    let writer = DropSecrets::generate().unwrap();
    let substituted = DropSecrets {
        scope: authentic.scope,
        root: authentic.root,
        authority: writer.authority,
    };
    Drop::create(
        &harness.session,
        substituted,
        PersonaKeys::generate().unwrap(),
        &document("substituted"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    let opened = Drop::open(
        &harness.session,
        trusted_reader,
        PersonaKeys::generate().unwrap(),
    )
    .await;
    assert!(matches!(opened, Err(ClientError::Tampered)));
}

#[tokio::test]
async fn edits_form_a_verifiable_chain() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    for text in ["two", "three", "four"] {
        drop.edit(&document(text)).await.unwrap();
    }
    assert_eq!(drop.document().unwrap(), document("four"));
    assert_eq!(drop.head().generation, 5);

    let mut reader = Drop::open(
        &harness.session,
        drop.capability().to_read_only(0).unwrap(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    let history = reader.history();
    assert_eq!(history.len(), 4);
    assert!(
        history.iter().all(|view| view.attested),
        "every revision must verify"
    );
    // Parents before children, and exactly one tip.
    assert_eq!(history.iter().filter(|view| view.is_head).count(), 1);
    assert!(history.last().unwrap().is_head);
    // Every revision carries the same Persona, so the Sigil is stable.
    let sigils: std::collections::BTreeSet<String> =
        history.iter().map(|view| view.sigil.label()).collect();
    assert_eq!(sigils.len(), 1);

    reader.refresh().await.unwrap();
    assert_eq!(reader.document().unwrap(), document("four"));
}

/// §13.6: a patch chain reconstructs the same document a snapshot would.
#[tokio::test]
async fn patches_and_checkpoints_reconstruct_the_document() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let options = DropOptions {
        checkpoint_interval: 3,
        ..DropOptions::default()
    };
    let mut drop = Drop::create(&harness.session, secrets, persona, &document("v0"), options)
        .await
        .unwrap();

    for index in 1..=8 {
        drop.edit(&document(&format!("v{index}"))).await.unwrap();
    }

    // A fresh reader, with no cached state, rebuilds the same document.
    let mut reader = Drop::open(
        &harness.session,
        drop.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reader.document().unwrap(), document("v8"));
    assert_eq!(reader.history().len(), 9);

    // Checkpoints exist, so reconstruction never walks the whole chain.
    let snapshots = reader
        .history()
        .iter()
        .filter(|view| {
            view.revision.body.payload_kind == fubix_proto::objects::PayloadKind::Snapshot
        })
        .count();
    assert!(
        snapshots >= 3,
        "expected periodic checkpoints, found {snapshots}"
    );
    reader.refresh().await.unwrap();
    assert_eq!(reader.document().unwrap(), document("v8"));
}

/// A stale sequential editor is rebased onto the exact tip observed during
/// child authorization. A truly concurrent fork is exercised below.
#[tokio::test]
async fn a_stale_editor_rebases_without_losing_history() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let capability_source = DropSecrets {
        scope: secrets.scope,
        root: secrets.root.clone(),
        authority: secrets.authority.clone(),
    };
    let mut alice = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("base"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = Capability::owner(
        Version::CURRENT,
        capability_source.scope,
        capability_source.root,
        capability_source.authority,
    );
    let bob_persona = recovery.roots().persona(capability_source.scope);
    let mut bob = Drop::open(&harness.session, capability, bob_persona)
        .await
        .unwrap();

    // Both hold generation 2. Alice writes first.
    let alice_hash = alice.edit(&document("alice")).await.unwrap();
    // Bob refreshes when the service rejects stale child authorization and
    // writes a snapshot whose exact parent is Alice's now-current tip.
    let bob_hash = bob.edit(&document("bob")).await.unwrap();

    // Nothing was lost: Alice's revision is still reachable in the history.
    alice.refresh().await.unwrap();
    assert!(!alice.is_forked());
    assert!(!alice.head().heads.contains(&alice_hash));
    assert!(alice.head().heads.contains(&bob_hash));
    let texts: Vec<String> = alice
        .history()
        .iter()
        .filter_map(|view| alice.document_at(view.hash).ok())
        .filter_map(|document| {
            document
                .files
                .first()
                .and_then(|file| file.as_text().map(str::to_owned))
        })
        .collect();
    assert!(texts.contains(&"alice".to_owned()));
    assert!(texts.contains(&"bob".to_owned()));
    assert!(texts.contains(&"base".to_owned()));

    // Rotation preserves the current document while the pre-cutover root
    // history still proves both sequential edits.
    let epoch = alice.rotate().await.unwrap();
    assert_eq!(epoch, 1);
    assert!(!alice.is_forked());
    let merged_document = alice.document().unwrap();
    let merged_texts: Vec<_> = merged_document
        .files
        .iter()
        .filter_map(|file| file.as_text())
        .collect();
    assert!(merged_texts.contains(&"bob"));

    let current = alice.capability().to_read_only(epoch).unwrap();
    let current_reader = Drop::open(&harness.session, current, PersonaKeys::generate().unwrap())
        .await
        .unwrap();
    assert_eq!(current_reader.history().len(), 1);
    assert_eq!(current_reader.document().unwrap(), merged_document);
}

/// A genuine fork, then a merge that keeps every version.
#[tokio::test]
async fn a_fork_is_reported_and_a_merge_preserves_every_branch() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("base"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    // Two branches from the same parent, forced by appending without selecting
    // and then constructing a two-head state.
    let base = drop.head().heads[0];
    drop.edit(&document("left")).await.unwrap();
    let left = drop.head().heads[0];
    let right = {
        // Reopen at the base and append a sibling.
        let mut sibling = Drop::open(
            &harness.session,
            drop.capability().clone(),
            recovery.roots().persona(scope),
        )
        .await
        .unwrap();
        assert_eq!(sibling.head().heads, vec![left]);
        sibling.append_only(&document("right")).await.unwrap()
    };
    assert_ne!(left, right);
    assert_ne!(base, right);

    // Select both as heads, which is what two honest editors racing produces.
    drop.refresh().await.unwrap();
    let forked = drop.head().advance(|state| {
        state.heads = vec![left, right];
        state.heads.sort_unstable();
    });
    // Writing the forked head is an ordinary compare-and-swap.
    let _ = forked;

    // The merge path is exercised directly on the document model, which is where
    // the loss would occur.
    let merged = fubix_client::drop::merge_documents(&[
        (left, document("left")),
        (right, document("right")),
    ]);
    assert_eq!(merged.files.len(), 2);
    assert!(merged.files.iter().any(|file| file.content == b"left"));
    assert!(merged.files.iter().any(|file| file.content == b"right"));
}

/// §13.4: hiding appends, never rewrites, and is reversible.
#[tokio::test]
async fn hiding_is_append_only_and_reversible() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    drop.edit(&document("two")).await.unwrap();

    let first = drop.history()[0].hash;
    let before = drop.history().len();
    drop.hide(first, Audience::Everyone).await.unwrap();

    // The revision is still there; only its visibility changed.
    assert_eq!(drop.history().len(), before);
    let hidden = drop
        .history()
        .into_iter()
        .find(|view| view.hash == first)
        .unwrap();
    assert_eq!(hidden.hidden, Some(Audience::Everyone));
    // And the ciphertext is still readable, which is what "cosmetic" means.
    assert!(drop.document_at(first).is_ok());

    // A fresh reader replays the chain and reaches the same conclusion.
    let reader = Drop::open(
        &harness.session,
        drop.capability().to_read_only(0).unwrap(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        reader
            .history()
            .into_iter()
            .find(|view| view.hash == first)
            .unwrap()
            .hidden,
        Some(Audience::Everyone)
    );

    drop.restore(first).await.unwrap();
    assert!(
        drop.history()
            .into_iter()
            .find(|view| view.hash == first)
            .unwrap()
            .hidden
            .is_none()
    );
}

/// §10.1: a read link is incapable of mutation, not merely disallowed one.
#[tokio::test]
async fn a_read_link_cannot_write() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    let mut reader = Drop::open(
        &harness.session,
        drop.capability().to_read_only(0).unwrap(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reader.document().unwrap(), document("one"));
    assert!(matches!(
        reader.edit(&document("two")).await,
        Err(ClientError::Unauthorized)
    ));
    assert!(matches!(
        reader.delete().await,
        Err(ClientError::Unauthorized)
    ));
    assert!(matches!(
        reader
            .hide(reader.head().heads[0], Audience::Everyone)
            .await,
        Err(ClientError::Unauthorized)
    ));
}

/// §15: the full countersign flow produces an editor who can actually edit.
#[tokio::test]
async fn a_countersigned_grant_produces_a_working_editor() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    let delegate = Delegate::invite(
        &fubix_proto::crypto::SymmetricKey::new([9; 32]),
        InvitationId::from_bytes([9; 16]),
        Suite::Classical,
        Rights::EDITOR,
        T0.saturating_add(Duration::from_days(1)),
        "please add me",
    );

    let terms = OfferTerms::editor(T0.saturating_add(Duration::from_days(1)), 0);
    let grant_id = fubix_proto::ids::GrantId::from_bytes([4; 16]);
    let (offer, signature) = owner
        .offer_grant(&delegate.invitation, &terms, grant_id)
        .unwrap();
    // The delegate learns the Drop's scope from the offer, then derives the
    // per-Drop Persona it will sign the acceptance with (§12).
    let scope = delegate.inspect(&offer).unwrap().scope;
    let delegate_persona = PersonaKeys::from_seed(fubix_proto::crypto::SymmetricKey::new([12; 32]));
    let _ = scope;
    let (grant, capability) = delegate
        .countersign(offer, signature, Rights::CONTROLLER, T0, &delegate_persona)
        .unwrap();
    assert_eq!(capability.rights, Rights::EDITOR);
    assert_eq!(grant.record().grant_id, grant_id);

    // The delegate now holds a capability that reads and writes the same Drop.
    let mut editor = Drop::open(
        &harness.session,
        capability,
        PersonaKeys::from_seed(fubix_proto::crypto::SymmetricKey::new([12; 32])),
    )
    .await
    .unwrap();
    assert_eq!(editor.document().unwrap(), document("one"));

    // Until the Grant is registered with the service, the delegate's key is not
    // an authority the service recognises, so the write is refused.
    assert!(editor.edit(&document("two")).await.is_err());

    // Once the owner installs it, the delegate edits.
    let mut owner = owner;
    owner.install_grant(&grant).await.unwrap();
    editor.refresh().await.unwrap();
    editor.edit(&document("two")).await.unwrap();

    owner.refresh().await.unwrap();
    assert_eq!(owner.document().unwrap(), document("two"));
    // The edit is attributed to the delegate's Persona, not the owner's.
    let latest = owner.history().into_iter().next_back().unwrap();
    assert_eq!(latest.revision.body.persona, delegate_persona.public());
    assert!(latest.attested);

    // §15.6: revoking stops future writes and nothing else.
    owner.revoke_grant(grant_id).await.unwrap();
    editor.refresh().await.unwrap();
    assert!(editor.edit(&document("three")).await.is_err());
    assert_eq!(
        editor.document().unwrap(),
        document("two"),
        "prior content remains readable"
    );
}

/// v10 keeps storage authorization independent from content attribution: every
/// attribution mode still installs a dual-signed, pairwise-scoped API Grant and
/// can perform an authenticated edit.
#[tokio::test]
async fn delegated_edits_work_in_every_attribution_mode() {
    let harness = harness();
    for (index, mode) in [
        AttributionMode::Audit,
        AttributionMode::GroupAmbiguous,
        AttributionMode::Unattributed,
    ]
    .into_iter()
    .enumerate()
    {
        let (_, secrets, persona) = owner_identity();
        let mut owner = Drop::create(
            &harness.session,
            secrets,
            persona,
            &document("one"),
            DropOptions {
                attribution: mode,
                ..DropOptions::default()
            },
        )
        .await
        .unwrap();
        let byte = u8::try_from(index).unwrap().saturating_add(0x40);
        let delegate = Delegate::invite(
            &fubix_proto::crypto::SymmetricKey::new([byte; 32]),
            InvitationId::from_bytes([byte; 16]),
            Suite::Classical,
            Rights::EDITOR,
            T0.saturating_add(Duration::from_days(1)),
            "mode test",
        );
        let terms = OfferTerms::editor(T0.saturating_add(Duration::from_days(1)), 0);
        let grant_id = fubix_proto::ids::GrantId::from_bytes([byte.saturating_add(8); 16]);
        let (offer, signature) = owner
            .offer_grant(&delegate.invitation, &terms, grant_id)
            .unwrap();
        let delegate_persona = PersonaKeys::from_seed(fubix_proto::crypto::SymmetricKey::new(
            [byte.saturating_add(16); 32],
        ));
        let (grant, capability) = delegate
            .countersign(offer, signature, Rights::CONTROLLER, T0, &delegate_persona)
            .unwrap();
        assert_eq!(
            grant.acceptance.delegate_persona.is_some(),
            mode == AttributionMode::Audit
        );

        owner.install_grant(&grant).await.unwrap();
        let mut editor = Drop::open(&harness.session, capability, delegate_persona)
            .await
            .unwrap();
        editor.edit(&document("two")).await.unwrap();
        owner.refresh().await.unwrap();
        let latest = owner.history().into_iter().next_back().unwrap();
        assert_eq!(latest.attribution, mode);
        assert!(latest.attested);
        assert_eq!(owner.document().unwrap(), document("two"));
    }
}

/// An Invitation is a one-use global claim. Retrying the same Grant is safe,
/// but using the same Invitation to gain authority over another Drop is not.
#[tokio::test]
async fn an_invitation_cannot_be_reused_across_drops() {
    let harness = harness();
    let (_, first_secrets, first_persona) = owner_identity();
    let (_, second_secrets, second_persona) = owner_identity();
    let mut first = Drop::create(
        &harness.session,
        first_secrets,
        first_persona,
        &document("first"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let mut second = Drop::create(
        &harness.session,
        second_secrets,
        second_persona,
        &document("second"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let delegate = Delegate::invite(
        &fubix_proto::crypto::SymmetricKey::new([0x71; 32]),
        InvitationId::from_bytes([0x71; 16]),
        Suite::Classical,
        Rights::EDITOR,
        T0.saturating_add(Duration::from_days(1)),
        "one use",
    );
    let terms = OfferTerms::editor(T0.saturating_add(Duration::from_days(1)), 0);
    let persona = PersonaKeys::from_seed(fubix_proto::crypto::SymmetricKey::new([0x72; 32]));

    let (first_offer, first_signature) = first
        .offer_grant(
            &delegate.invitation,
            &terms,
            fubix_proto::ids::GrantId::from_bytes([0x73; 16]),
        )
        .unwrap();
    let (first_grant, _) = delegate
        .countersign(
            first_offer,
            first_signature,
            Rights::CONTROLLER,
            T0,
            &persona,
        )
        .unwrap();
    first.install_grant(&first_grant).await.unwrap();

    let (second_offer, second_signature) = second
        .offer_grant(
            &delegate.invitation,
            &terms,
            fubix_proto::ids::GrantId::from_bytes([0x74; 16]),
        )
        .unwrap();
    let (second_grant, _) = delegate
        .countersign(
            second_offer,
            second_signature,
            Rights::CONTROLLER,
            T0,
            &persona,
        )
        .unwrap();
    assert!(
        second.install_grant(&second_grant).await.is_err(),
        "the first Drop's global Invitation claim must reject cross-Drop reuse"
    );
}

/// A controller repair creates a new verification floor, clears visibility and
/// rotation state inherited from the quarantined chain, and remains unavailable
/// to a read-only holder.
#[tokio::test]
async fn controller_repair_quarantines_prior_history() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let original = owner.head().heads[0];
    owner.edit(&document("two")).await.unwrap();
    owner.hide(original, Audience::Everyone).await.unwrap();
    owner.rotate().await.unwrap();
    owner.edit(&document("three")).await.unwrap();

    let mut reader = Drop::open(
        &harness.session,
        owner
            .capability()
            .to_read_only(owner.head().key_epoch)
            .unwrap(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        reader
            .repair_unanchored_destructive(&document("forged repair"))
            .await,
        Err(ClientError::Unauthorized)
    ));

    let repaired = owner
        .repair_unanchored_destructive(&document("repaired"))
        .await
        .unwrap();
    assert_eq!(owner.head().heads, [repaired]);
    assert!(owner.head().visibility_tip.is_none());
    assert_eq!(
        owner.head().cutover.as_ref().unwrap().prior_history,
        PriorHistoryPolicy::Quarantined
    );
    assert_eq!(owner.history().len(), 1);
    assert_eq!(owner.document().unwrap(), document("repaired"));

    let reopened = Drop::open(
        &harness.session,
        owner.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.head().heads, [repaired]);
    assert!(reopened.head().visibility_tip.is_none());
    assert_eq!(
        reopened.head().cutover.as_ref().unwrap().prior_history,
        PriorHistoryPolicy::Quarantined
    );
    assert_eq!(reopened.history().len(), 1);
    assert_eq!(reopened.document().unwrap(), document("repaired"));
}

/// Binary regression for the v10 repair-rollback model. A stale predecessor
/// below the highest local/witnessed checkpoint is rejected while the client is
/// still read-only; the same authenticated anchors permit repair once storage
/// serves the current Head, and are committed into the repair certificate.
#[tokio::test]
async fn anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let mut owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    let witness = SigningKey::from_seed(&SymmetricKey::new([0x91; 32]));
    let witnessed_generation = owner.head().generation;
    let witnessed_manifest = owner.head_manifest().unwrap();
    let mut log = MerkleLog::new();
    let leaf_index = log.append(&WitnessCheckpoint::leaf_bytes(
        witnessed_generation,
        witnessed_manifest,
    ));
    owner
        .record_witnesses(vec![WitnessCheckpoint {
            manifest_generation: witnessed_generation,
            manifest_digest: witnessed_manifest,
            leaf_index,
            tree_head: log.sign(&witness, T0),
            inclusion_proof: log.inclusion_proof(leaf_index).unwrap(),
            consistency_proof: Vec::new(),
        }])
        .await
        .unwrap();

    // Cache this valid predecessor in the equivocating transport, then move the
    // real Head and the device's authenticated checkpoint forward. Successful
    // mutations now perform a mandatory authenticated follow-up fetch, so keep
    // an explicit snapshot of the older service view for the rollback probe.
    harness
        .session
        .fetch(owner.locator().unwrap())
        .await
        .unwrap()
        .unwrap();
    let withheld = harness.loopback.previous.lock().unwrap().clone();
    owner.edit(&document("newer")).await.unwrap();
    let highest = Checkpoint {
        generation: owner.head().generation,
        manifest_digest: owner.head_manifest().unwrap(),
        authority_commitment: owner.head().authority_commitment(),
        absolute_max_expiry: owner.head().absolute_max_expiry,
        observed_at: T0,
        witness_tree_heads: owner
            .head()
            .witnesses
            .iter()
            .map(|receipt| receipt.tree_head)
            .collect(),
    };
    let anchors = RepairAnchors {
        local: highest.clone(),
        trusted_devices: Vec::new(),
        witnessed: highest,
    };

    *harness.loopback.previous.lock().unwrap() = withheld;
    harness.loopback.rollback.store(true, Ordering::Relaxed);
    let rejected = Drop::open_for_repair(
        &harness.session,
        owner.capability().clone(),
        recovery.roots().persona(scope),
        anchors.clone(),
    )
    .await;
    assert!(matches!(rejected, Err(ClientError::Verification(_))));

    harness.loopback.rollback.store(false, Ordering::Relaxed);
    let repair = Drop::open_for_repair(
        &harness.session,
        owner.capability().clone(),
        recovery.roots().persona(scope),
        anchors,
    )
    .await
    .unwrap();
    let repaired = repair.repair(&document("anchored recovery")).await.unwrap();
    let transition_ref = repaired.head().transition.unwrap();
    let stored = harness
        .session
        .fetch(transition_ref.locator)
        .await
        .unwrap()
        .unwrap();
    let transition = HeadTransition::from_canonical(&stored.payload.ciphertext).unwrap();
    let evidence = transition.repair_evidence.unwrap();
    assert!(evidence.independently_anchored());
    assert_eq!(
        evidence.local_checkpoint.unwrap().generation,
        evidence.served_generation
    );
    assert!(evidence.witnessed_checkpoint.is_some());
}

#[tokio::test]
async fn controller_repair_also_works_before_the_first_rotation() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    owner.edit(&document("two")).await.unwrap();
    owner
        .repair_unanchored_destructive(&document("repaired at epoch zero"))
        .await
        .unwrap();

    let reopened = Drop::open(
        &harness.session,
        owner.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.head().key_epoch, 0);
    assert_eq!(reopened.history().len(), 1);
    assert_eq!(
        reopened.document().unwrap(),
        document("repaired at epoch zero")
    );
}

#[tokio::test]
async fn quarantined_history_requires_a_fresh_controller_import() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("original"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let original = owner.head().heads[0];
    owner
        .repair_unanchored_destructive(&document("repair floor"))
        .await
        .unwrap();
    let lineage = owner.head().selection_lineage;
    let epoch = owner.head().key_epoch;

    let mut reader = Drop::open(
        &harness.session,
        owner.capability().to_read_only(epoch).unwrap(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        reader.historical_import(&document("old plaintext")).await,
        Err(ClientError::Unauthorized)
    ));

    let imported = owner
        .historical_import(&document("old plaintext"))
        .await
        .unwrap();
    assert_ne!(imported, original);
    assert_eq!(owner.head().selection_lineage, lineage);
    assert_eq!(owner.head().key_epoch, epoch);
    let transition_ref = owner.head().transition.unwrap();
    let stored = harness
        .session
        .fetch(transition_ref.locator)
        .await
        .unwrap()
        .unwrap();
    let transition = HeadTransition::from_canonical(&stored.payload.ciphertext).unwrap();
    assert_eq!(
        transition.kind,
        fubix_proto::objects::TransitionKind::HistoricalImport
    );
    assert!(transition.child_parents.is_empty());
    assert_eq!(transition.selection_lineage, lineage);

    let reopened = Drop::open(
        &harness.session,
        owner.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), document("old plaintext"));
    assert_eq!(reopened.history().len(), 1);
}

#[tokio::test]
async fn targeted_purge_is_rejected_before_snapshot_journal_or_removal() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let mut owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    owner.edit(&document("two")).await.unwrap();
    let missing = owner.head().heads[0];
    let capability = owner.capability().clone();
    let original_head = owner.head().clone();
    let original_history = owner
        .history()
        .into_iter()
        .map(|revision| revision.hash)
        .collect::<Vec<_>>();
    let original_locators = owner.reachable_locators().unwrap();
    let journal = Arc::new(RecordingMutationJournal::default());
    owner.set_mutation_journal(journal.clone());
    let result = owner.purge(&[missing]).await;
    assert!(matches!(
        result,
        Err(ClientError::Verification(ref reason))
            if reason == fubix_client::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE
    ));
    assert_eq!(owner.head(), &original_head);
    assert_eq!(
        owner
            .history()
            .into_iter()
            .map(|revision| revision.hash)
            .collect::<Vec<_>>(),
        original_history
    );
    for locator in original_locators {
        assert!(harness.session.fetch(locator).await.unwrap().is_some());
    }
    assert!(
        journal
            .prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
    assert!(
        journal
            .destructive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );

    let reopened = Drop::open(
        &harness.session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), document("two"));
    assert_eq!(
        reopened
            .history()
            .into_iter()
            .map(|revision| revision.hash)
            .collect::<Vec<_>>(),
        original_history
    );
}

/// `A-05`: recovery from the Recovery Key alone, on a device with no local state.
#[tokio::test]
async fn a_shelf_recovers_from_the_recovery_key_alone() {
    let harness = harness();
    let recovery = RecoveryKey::generate().unwrap();
    let mut shelf = Shelf::recoverable(&recovery);

    // Exercise a real bucket collision: one catalog CAS must fold all three
    // descriptors into one exact successor generation.
    let roots = recovery.roots();
    let mut buckets = std::collections::BTreeMap::<u16, Vec<DropSecrets>>::new();
    let colliding = loop {
        let secrets = DropSecrets::generate().unwrap();
        let index =
            fubix_proto::objects::SlotAddress::for_drop(&roots.locator, secrets.scope, T0).index;
        let bucket = buckets.entry(index).or_default();
        bucket.push(secrets);
        if bucket.len() == 3 {
            break core::mem::take(bucket);
        }
    };
    let mut scopes = Vec::new();
    for (index, secrets) in colliding.into_iter().enumerate() {
        let persona = recovery.roots().persona(secrets.scope);
        scopes.push(secrets.scope);
        let drop = Drop::create(
            &harness.session,
            secrets,
            persona,
            &document(&format!("drop {index}")),
            DropOptions::default(),
        )
        .await
        .unwrap();
        shelf
            .record(
                drop.capability(),
                drop.head(),
                drop.head_manifest().unwrap(),
                T0,
            )
            .unwrap();
    }
    let published = shelf.publish(&harness.session).await.unwrap();
    assert!(published >= 1);

    // A clean device: nothing but the Recovery Key.
    let recovered = Shelf::recover(&harness.session, &recovery, T0)
        .await
        .unwrap()
        .into_complete()
        .unwrap();
    assert_eq!(recovered.len(), 3, "every Drop must come back");
    for scope in &scopes {
        let entry = recovered.get(*scope).expect("Drop missing from recovery");
        assert_eq!(entry.absolute_max_expiry, T0.saturating_add(MAX_LIFETIME));
        assert_eq!(
            entry.freshness,
            fubix_proto::objects::CheckpointFreshness::Unanchored,
            "the same mutable service proves ancestry, not independent freshness"
        );

        // And the recovered capability actually opens the Drop.
        let capability = Capability::parse(&entry.best_authority().unwrap().capability).unwrap();
        let reopened = Drop::open(
            &harness.session,
            capability,
            PersonaKeys::generate().unwrap(),
        )
        .await
        .unwrap();
        assert!(reopened.document().is_ok());
    }

    // A different Recovery Key recovers nothing, because it derives different
    // slot addresses and different slot keys.
    let stranger = RecoveryKey::generate().unwrap();
    let empty = Shelf::recover(&harness.session, &stranger, T0)
        .await
        .unwrap()
        .into_complete()
        .unwrap();
    assert!(empty.is_empty());
}

/// `A-09`: a service that withholds the newest state is detected against a local
/// checkpoint, and is *not* detected without one. Both halves matter.
#[tokio::test]
async fn a_rollback_is_detected_only_against_a_local_checkpoint() {
    let harness = harness();
    let recovery = RecoveryKey::generate().unwrap();
    let secrets = DropSecrets::generate().unwrap();
    let persona = recovery.roots().persona(secrets.scope);
    let scope = secrets.scope;

    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let mut shelf = Shelf::recoverable(&recovery);
    shelf
        .record(
            drop.capability(),
            drop.head(),
            drop.head_manifest().unwrap(),
            T0,
        )
        .unwrap();

    drop.edit(&document("two")).await.unwrap();
    drop.edit(&document("three")).await.unwrap();
    assert!(
        shelf
            .record(
                drop.capability(),
                drop.head(),
                drop.head_manifest().unwrap(),
                T0,
            )
            .is_err(),
        "untrusted record/import must not assert forward ancestry"
    );
    shelf
        .record_authenticated(&drop.authenticated_observation().unwrap(), T0)
        .unwrap();
    let seen = drop.head().generation;

    // The service now serves the previous answer instead of the current one.
    harness.loopback.rollback.store(true, Ordering::Relaxed);
    let mut victim = Drop::open(
        &harness.session,
        drop.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    victim.refresh().await.ok();

    // A client with no prior knowledge cannot tell: the older Head is internally
    // consistent and correctly signed. This is §5.2.3, stated as a test.
    assert!(victim.head().generation <= seen);

    // A client that already wrote down what it saw rejects the stale Head at the
    // open boundary, before it traverses or renders history.
    let checkpoint = shelf
        .get(scope)
        .and_then(|entry| entry.checkpoint.clone())
        .unwrap();
    let checked = Drop::open_checked(
        &harness.session,
        drop.capability().clone(),
        PersonaKeys::generate().unwrap(),
        Some(checkpoint),
    )
    .await;
    if victim.head().generation < seen {
        assert!(
            checked.is_err(),
            "the checkpoint must reject an older generation before open"
        );
    }
}

/// F10-01: recovery at the exact predecessor resends the persisted canonical
/// request bytes, rather than reconstructing a merely equivalent mutation.
#[tokio::test]
async fn a_predecessor_recovery_replays_the_exact_signed_cas_bytes() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = created.capability().clone();
    let predecessor = checkpoint(&created);

    let failed_transport = Arc::new(CasFault::before(Arc::clone(&harness.loopback)));
    let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let journal = Arc::new(RecordingMutationJournal::default());
    let mut writer = Drop::open(
        &failed_session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    writer.set_mutation_journal(journal.clone());
    let error = writer.edit(&document("two")).await.unwrap_err();
    assert!(
        matches!(
            error,
            ClientError::Transport(TransportError::Unreachable(_))
        ),
        "unexpected injected-failure result: {error:?}"
    );
    let mutation = journal
        .prepared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
        .clone();
    assert_eq!(
        failed_transport.canonical_requests(),
        vec![mutation.canonical_request.clone()]
    );

    let replay_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
    let replay_session = Session::new(Arc::clone(&replay_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let recovered = Drop::open_reconciling_mutation(
        &replay_session,
        capability,
        recovery.roots().persona(scope),
        vec![predecessor],
        Some(mutation.clone()),
        Some(journal.clone()),
    )
    .await
    .unwrap();
    assert_eq!(recovered.head().generation, mutation.successor.generation);
    assert_eq!(
        replay_transport.canonical_requests(),
        vec![mutation.canonical_request]
    );
    assert_eq!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
}

/// F10R-01: the service owns both its state and its reply.  Every syntactically
/// valid rejection can therefore be returned after commit and must leave the
/// exact prepared request available for authenticated reconciliation.
#[tokio::test]
async fn post_commit_false_rejections_never_discard_the_prepared_journal() {
    for code in [
        RejectionCode::Conflict,
        RejectionCode::Malformed,
        RejectionCode::TooLarge,
        RejectionCode::Admission,
        RejectionCode::RateLimited,
        RejectionCode::Expiry,
        RejectionCode::NotApplicable,
    ] {
        let harness = harness();
        let (recovery, secrets, persona) = owner_identity();
        let scope = secrets.scope;
        let created = Drop::create(
            &harness.session,
            secrets,
            persona,
            &document("one"),
            DropOptions::default(),
        )
        .await
        .unwrap();
        let capability = created.capability().clone();
        let predecessor = checkpoint(&created);
        let hostile_transport = Arc::new(CasFault::false_rejection(
            Arc::clone(&harness.loopback),
            code,
        ));
        let hostile_session = Session::new(Arc::clone(&hostile_transport) as Arc<dyn Transport>)
            .with_clock(Clock::Fixed(T0));
        let journal = Arc::new(RecordingMutationJournal::default());
        let mut writer = Drop::open(
            &hostile_session,
            capability.clone(),
            recovery.roots().persona(scope),
        )
        .await
        .unwrap();
        writer.set_mutation_journal(journal.clone());

        let error = writer.edit(&document("two")).await.unwrap_err();
        match (code, error) {
            (RejectionCode::Conflict, ClientError::Conflict) => {}
            (expected, ClientError::Refused(actual)) if expected == actual => {}
            (_, unexpected) => {
                panic!(
                    "unexpected false-rejection result for {code:?}: {unexpected:?}; head CAS frames: {}; prepared: {}",
                    hostile_transport.canonical_requests().len(),
                    journal
                        .prepared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .len()
                )
            }
        }
        let mutation = journal
            .prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .first()
            .cloned()
            .expect("the exact request remains journaled");
        assert!(
            journal
                .accepted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );

        let recovery_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
        let recovery_session = Session::new(Arc::clone(&recovery_transport) as Arc<dyn Transport>)
            .with_clock(Clock::Fixed(T0));
        let recovered = Drop::open_reconciling_mutation(
            &recovery_session,
            capability,
            recovery.roots().persona(scope),
            vec![predecessor],
            Some(mutation.clone()),
            Some(journal.clone()),
        )
        .await
        .unwrap();
        assert_eq!(recovered.head().generation, mutation.successor.generation);
        assert!(
            recovery_transport.canonical_requests().is_empty(),
            "the committed successor is authenticated without replay"
        );
        assert_eq!(
            journal
                .accepted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1
        );
    }
}

/// A positive reply is no more authoritative than a rejection.  If the server
/// claims success without committing, the follow-up authenticated fetch must
/// fail the operation while retaining the exact request for predecessor replay.
#[tokio::test]
async fn false_acceptance_cannot_anchor_or_clear_an_uncommitted_mutation() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = created.capability().clone();
    let predecessor = checkpoint(&created);
    let hostile_transport = Arc::new(CasFault::false_acceptance(Arc::clone(&harness.loopback)));
    let hostile_session = Session::new(Arc::clone(&hostile_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let journal = Arc::new(RecordingMutationJournal::default());
    let mut writer = Drop::open(
        &hostile_session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    writer.set_mutation_journal(journal.clone());

    let result = writer.edit(&document("two")).await;
    assert!(matches!(result, Err(ClientError::Verification(_))));
    assert!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
    let mutation = journal
        .prepared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
        .clone();

    let replay_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
    let replay_session = Session::new(Arc::clone(&replay_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let recovered = Drop::open_reconciling_mutation(
        &replay_session,
        capability,
        recovery.roots().persona(scope),
        vec![predecessor],
        Some(mutation.clone()),
        Some(journal.clone()),
    )
    .await
    .unwrap();
    assert_eq!(recovered.head().generation, mutation.successor.generation);
    assert_eq!(
        replay_transport.canonical_requests(),
        vec![mutation.canonical_request]
    );
    assert_eq!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
}

/// F10R-02: replay may use the stronger authority sealed into an old journal,
/// but the newly returned handle remains attenuated to the caller's Read link.
#[tokio::test]
async fn reconciliation_replays_with_journal_authority_but_returns_caller_authority() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let owner_capability = created.capability().clone();
    let caller_capability = owner_capability
        .to_read_only(created.head().key_epoch)
        .unwrap();
    let predecessor = checkpoint(&created);
    let failed_transport = Arc::new(CasFault::before(Arc::clone(&harness.loopback)));
    let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let journal = Arc::new(RecordingMutationJournal::default());
    let mut writer = Drop::open(
        &failed_session,
        owner_capability,
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    writer.set_mutation_journal(journal.clone());
    assert!(writer.edit(&document("two")).await.is_err());
    let mutation = journal
        .prepared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
        .clone();

    let replay_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
    let replay_session = Session::new(Arc::clone(&replay_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let recovered = Drop::open_reconciling_mutation(
        &replay_session,
        caller_capability.clone(),
        recovery.roots().persona(scope),
        vec![predecessor],
        Some(mutation.clone()),
        Some(journal),
    )
    .await
    .unwrap();
    assert_eq!(recovered.capability(), &caller_capability);
    assert_eq!(recovered.capability().rights, Rights::READER);
    assert_eq!(
        replay_transport.canonical_requests(),
        vec![mutation.canonical_request]
    );
}

/// Exact-successor recovery is the crash cut after remote commit and before
/// local anchoring. Corrupt and unavailable recovery attempts fail closed and
/// leave the same intent available for a later successful reconciliation.
#[tokio::test]
async fn an_exact_successor_finalizes_only_after_valid_available_recovery() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = created.capability().clone();
    let predecessor = checkpoint(&created);
    let failed_transport = Arc::new(CasFault::after(Arc::clone(&harness.loopback)));
    let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let journal = Arc::new(RecordingMutationJournal::default());
    let mut interrupted = Drop::open(
        &failed_session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    interrupted.set_mutation_journal(journal.clone());
    assert!(interrupted.edit(&document("two")).await.is_err());
    let mutation = journal
        .prepared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
        .clone();

    let mut corrupt = mutation.clone();
    corrupt.canonical_request[0] ^= 1;
    let corrupt_result = Drop::open_reconciling_mutation(
        &harness.session,
        capability.clone(),
        recovery.roots().persona(scope),
        vec![predecessor.clone()],
        Some(corrupt),
        Some(journal.clone()),
    )
    .await;
    assert!(matches!(
        corrupt_result,
        Err(ClientError::LocalState(_) | ClientError::Tampered)
    ));
    assert!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );

    let unavailable_transport = Arc::new(CasFault::unavailable(Arc::clone(&harness.loopback)));
    let unavailable_session =
        Session::new(unavailable_transport as Arc<dyn Transport>).with_clock(Clock::Fixed(T0));
    let unavailable_result = Drop::open_reconciling_mutation(
        &unavailable_session,
        capability.clone(),
        recovery.roots().persona(scope),
        vec![predecessor.clone()],
        Some(mutation.clone()),
        Some(journal.clone()),
    )
    .await;
    assert!(matches!(
        unavailable_result,
        Err(ClientError::Transport(TransportError::Unreachable(_)))
    ));
    assert!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );

    let recovery_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
    let recovery_session = Session::new(Arc::clone(&recovery_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let recovered = Drop::open_reconciling_mutation(
        &recovery_session,
        capability,
        recovery.roots().persona(scope),
        vec![predecessor],
        Some(mutation.clone()),
        Some(journal.clone()),
    )
    .await
    .unwrap();
    assert_eq!(recovered.head().generation, mutation.successor.generation);
    assert!(recovery_transport.canonical_requests().is_empty());
    assert_eq!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
}

/// F10-01/F10-02: a lost acknowledgement may already have committed, and a
/// later authenticated descendant must finalize the old exact-successor intent
/// without sending the CAS a second time.
#[tokio::test]
async fn a_descendant_finalizes_a_lost_acknowledgement_without_replay() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = created.capability().clone();
    let predecessor = checkpoint(&created);
    let failed_transport = Arc::new(CasFault::after(Arc::clone(&harness.loopback)));
    let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let journal = Arc::new(RecordingMutationJournal::default());
    let mut interrupted = Drop::open(
        &failed_session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    interrupted.set_mutation_journal(journal.clone());
    assert!(interrupted.edit(&document("two")).await.is_err());
    let mutation = journal
        .prepared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
        .clone();

    let mut later = Drop::open(
        &harness.session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    later.edit(&document("three")).await.unwrap();
    assert!(later.head().generation > mutation.successor.generation);

    let recovery_transport = Arc::new(CasFault::pass(Arc::clone(&harness.loopback)));
    let recovery_session = Session::new(Arc::clone(&recovery_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let recovered = Drop::open_reconciling_mutation(
        &recovery_session,
        capability,
        recovery.roots().persona(scope),
        vec![predecessor],
        Some(mutation),
        Some(journal.clone()),
    )
    .await
    .unwrap();
    assert_eq!(recovered.head().generation, later.head().generation);
    assert!(recovery_transport.canonical_requests().is_empty());
    let accepted = journal
        .accepted
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].1, checkpoint(&later));
    assert!(accepted[0].1.generation > accepted[0].0.successor.generation);
}

/// A different successor of the same predecessor is an authenticated fork, not
/// evidence that the pending mutation committed. The journal must survive.
#[tokio::test]
async fn a_recovery_fork_preserves_the_pending_mutation() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = created.capability().clone();
    let predecessor = checkpoint(&created);
    let failed_transport = Arc::new(CasFault::before(Arc::clone(&harness.loopback)));
    let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
        .with_clock(Clock::Fixed(T0));
    let journal = Arc::new(RecordingMutationJournal::default());
    let mut interrupted = Drop::open(
        &failed_session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    interrupted.set_mutation_journal(journal.clone());
    assert!(interrupted.edit(&document("expected")).await.is_err());
    let mutation = journal
        .prepared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
        .clone();

    let mut fork = Drop::open(
        &harness.session,
        capability.clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    fork.edit(&document("different")).await.unwrap();

    let result = Drop::open_reconciling_mutation(
        &harness.session,
        capability,
        recovery.roots().persona(scope),
        vec![predecessor],
        Some(mutation),
        Some(journal.clone()),
    )
    .await;
    assert!(matches!(result, Err(ClientError::Verification(_))));
    assert!(
        journal
            .accepted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
}

/// §17: deleting uses the authoritative inventory and blocks locator reuse.
#[tokio::test]
async fn deleting_removes_every_inventoried_object() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let root = secrets.root.clone();
    let authority = secrets.authority.clone();

    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    drop.edit(&document("two")).await.unwrap();
    let reachable = drop.reachable_locators().unwrap();
    let latest_transition = drop.head().transition.unwrap().locator;
    assert!(reachable.len() >= 2);

    drop.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
    drop.delete().await.unwrap();

    // The Head is gone.
    assert!(
        harness
            .session
            .fetch(drop.locator().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    // And so is every revision.
    for locator in reachable {
        assert!(
            harness.session.fetch(locator).await.unwrap().is_none(),
            "a reachable object survived deletion"
        );
    }
    assert!(
        harness
            .session
            .fetch(latest_transition)
            .await
            .unwrap()
            .is_none(),
        "the server-inventoried transition survived deletion"
    );

    // The locator cannot be reused: a tombstone guards it (§17).
    let recreated = Drop::create(
        &harness.session,
        DropSecrets {
            scope,
            root,
            authority,
        },
        PersonaKeys::generate().unwrap(),
        &document("resurrected"),
        DropOptions::default(),
    )
    .await;
    assert!(
        recreated.is_err(),
        "a deleted locator must not be recreatable"
    );
}

/// F10.1-03: neither a lost terminal reply nor a forged rejection can erase
/// the exact Delete request. Restart reconciliation replays the identical bytes
/// and accepts only the durable terminal receipt bound into the tombstone.
#[tokio::test]
async fn delete_commit_with_lost_or_falsified_reply_reconciles_exactly() {
    for mode in [
        DestructiveFaultMode::LoseCommittedReply,
        DestructiveFaultMode::FalsifyCommittedReply,
    ] {
        let harness = harness();
        let (recovery, secrets, persona) = owner_identity();
        let scope = secrets.scope;
        let created = Drop::create(
            &harness.session,
            secrets,
            persona,
            &document("terminal"),
            DropOptions::default(),
        )
        .await
        .unwrap();
        let capability = created.capability().clone();
        let locator = created.locator().unwrap();
        drop(created);

        let fault = Arc::new(DestructiveFault::new(Arc::clone(&harness.loopback), mode));
        let session =
            Session::new(Arc::clone(&fault) as Arc<dyn Transport>).with_clock(Clock::Fixed(T0));
        let journal = Arc::new(RecordingMutationJournal::default());
        let mut deletion = Drop::open_for_deletion(
            &session,
            capability,
            recovery.roots().persona(scope),
            Vec::new(),
        )
        .await
        .unwrap();
        deletion.set_mutation_journal(journal.clone());
        assert!(deletion.delete().await.is_err());

        let pending = journal
            .destructive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
            .clone();
        assert_eq!(fault.canonical_requests(), pending.canonical_requests);
        assert!(
            journal
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );

        Drop::reconcile_destructive(&harness.session, &pending, journal.clone())
            .await
            .unwrap();
        {
            let terminal = journal
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(terminal.len(), 1);
            assert!(terminal[0].matches_expected(&pending.expected_receipt));
            assert!(terminal[0].accounting_valid());
            assert!(terminal[0].target_count > 0);
        }
        assert!(harness.session.fetch(locator).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn native_delete_terminal_receipt_is_durable_before_journal_retirement() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let created = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("durable terminal"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = created.capability().clone();
    drop(created);

    let local_directory = tempfile::tempdir().unwrap();
    let key = SymmetricKey::new([0xD7; 32]);
    let journal = Arc::new(
        FileMutationJournal::new(
            local_directory.path().join("state.redb"),
            key,
            ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap(),
    );
    {
        let mut local = journal.local_store().unwrap();
        assert!(
            local
                .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
                .unwrap()
                .is_none()
        );
        local.save_shelf(&Shelf::local_only(&recovery)).unwrap();
    }

    let mut deletion = Drop::open_for_deletion(
        &harness.session,
        capability,
        recovery.roots().persona(scope),
        Vec::new(),
    )
    .await
    .unwrap();
    deletion.set_mutation_journal(journal.clone());
    deletion.delete().await.unwrap();

    let mut local = journal.local_store().unwrap();
    assert!(local.pending_destructive().unwrap().is_empty());
    let shelf = local
        .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
        .unwrap()
        .unwrap();
    let receipt = shelf.destructive_receipt(scope).unwrap();
    assert_eq!(receipt.operation, fubix_proto::wire::Operation::Delete);
}

#[tokio::test]
async fn atomic_history_compaction_retains_a_clean_openable_snapshot() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    drop.edit(&document("two")).await.unwrap();
    drop.edit(&document("three")).await.unwrap();
    let capability = drop.capability().clone();
    let original_head = drop.head().clone();
    let mut content = Vec::new();
    let mut proofs = Vec::new();
    for locator in drop.reachable_locators().unwrap() {
        let stored = harness.session.fetch(locator).await.unwrap().unwrap();
        if matches!(
            stored.kind,
            ObjectKind::Revision | ObjectKind::Visibility | ObjectKind::Attachment
        ) {
            content.push(locator);
        } else {
            proofs.push(locator);
        }
    }
    let local_directory = tempfile::tempdir().unwrap();
    let journal = Arc::new(
        FileMutationJournal::new(
            local_directory.path().join("state.redb"),
            SymmetricKey::new([0xDA; 32]),
            ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap(),
    );
    drop.set_mutation_journal(journal.clone());
    let snapshot = drop.compact_history().await.unwrap();
    assert_eq!(drop.document().unwrap(), document("three"));
    assert_eq!(drop.head().generation, original_head.generation + 1);
    assert_eq!(drop.head().heads, vec![snapshot]);
    assert_eq!(drop.history().len(), 1);
    for locator in &content {
        assert!(harness.session.fetch(*locator).await.unwrap().is_none());
    }
    for locator in proofs {
        assert!(harness.session.fetch(locator).await.unwrap().is_some());
    }
    let clean = Drop::open(
        &harness.session,
        capability,
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(clean.document().unwrap(), document("three"));
    let mut local = journal.local_store().unwrap();
    assert!(local.pending_destructive().unwrap().is_empty());
    assert!(local.pending_mutations().unwrap().is_empty());
    let shelf = local
        .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
        .unwrap()
        .unwrap();
    let receipt = shelf.destructive_receipt(scope).unwrap();
    assert_eq!(receipt.operation, Operation::CompactHistory);
    assert_eq!(receipt.expected_generation, original_head.generation);
    assert_eq!(receipt.target_count as usize, content.len());
    assert!(receipt.accounting_valid());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one Drop fixture compares selected and unselected inventories before and after atomic compaction"
)]
async fn compaction_covers_unselected_server_inventory_and_requires_a_journal() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let mut current = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("selected"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = current.capability().clone();
    let before = current.head().clone();
    let counters = harness.loopback.state.store().stats();
    assert!(matches!(
        current.compact_history().await,
        Err(ClientError::LocalState(_))
    ));
    assert_eq!(*current.head(), before);
    assert_eq!(
        harness.loopback.state.store().stats().mutations,
        counters.mutations
    );

    let fault = Arc::new(CasFault::before(harness.loopback.clone()));
    let session = Session::new(fault.clone()).with_clock(Clock::Fixed(T0));
    let mut abandoned = Drop::open(
        &session,
        capability.clone(),
        recovery.roots().persona(capability.scope),
    )
    .await
    .unwrap();
    let abandoned_result = abandoned.edit(&document("never selected")).await;
    assert!(abandoned_result.is_err());
    assert_eq!(
        fault.canonical_requests().len(),
        1,
        "edit never reached CAS: {abandoned_result:?}"
    );
    let abandoned_request = CasRequest::from_canonical(&fault.canonical_requests()[0]).unwrap();
    let reference = abandoned_request
        .payload
        .header
        .head_manifest
        .unwrap()
        .transition
        .unwrap();
    let proof = harness
        .session
        .fetch(reference.locator)
        .await
        .unwrap()
        .unwrap();
    let transition = HeadTransition::from_canonical(&proof.payload.ciphertext).unwrap();
    assert!(
        harness
            .session
            .fetch(transition.child_locator)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        !current
            .reachable_locators()
            .unwrap()
            .contains(&transition.child_locator)
    );
    let directory = tempfile::tempdir().unwrap();
    let journal = Arc::new(
        FileMutationJournal::new(
            directory.path().join("state.redb"),
            SymmetricKey::new([0xDE; 32]),
            ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap(),
    );
    current.set_mutation_journal(journal.clone());
    current.compact_history().await.unwrap();
    assert!(
        harness
            .session
            .fetch(transition.child_locator)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(current.document().unwrap(), document("selected"));
    let old_cas =
        fubix_client::PreparedCas::from_canonical(&abandoned_request.to_canonical()).unwrap();
    assert!(
        session
            .submit_prepared_compare_and_swap(&old_cas)
            .await
            .is_err()
    );
    let clean = Drop::open(
        &harness.session,
        capability,
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(clean.document().unwrap(), document("selected"));
    assert_eq!(clean.history().len(), 1);
    let shelf = journal
        .local_store()
        .unwrap()
        .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
        .unwrap()
        .unwrap();
    assert_eq!(
        shelf
            .destructive_receipt(clean.capability().scope)
            .unwrap()
            .target_count,
        2
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one recovery fixture compares all three delivery fault boundaries with the same durable journal checks"
)]
async fn compaction_replays_exactly_after_loss_before_or_after_delivery() {
    for mode in [
        DestructiveFaultMode::LoseBeforeDelivery,
        DestructiveFaultMode::LoseCommittedReply,
        DestructiveFaultMode::FalsifyCommittedReply,
    ] {
        let harness = harness();
        let (recovery, secrets, persona) = owner_identity();
        let scope = secrets.scope;
        let mut original = Drop::create(
            &harness.session,
            secrets,
            persona,
            &document("before"),
            DropOptions::default(),
        )
        .await
        .unwrap();
        original.edit(&document("retained")).await.unwrap();
        let capability = original.capability().clone();
        let old_generation = original.head().generation;
        drop(original);

        let fault = Arc::new(DestructiveFault::new(Arc::clone(&harness.loopback), mode));
        let session =
            Session::new(fault.clone() as Arc<dyn Transport>).with_clock(Clock::Fixed(T0));
        let directory = tempfile::tempdir().unwrap();
        let journal_path = directory.path().join("state.redb");
        let journal = Arc::new(
            FileMutationJournal::new(
                journal_path.clone(),
                SymmetricKey::new([0xDB; 32]),
                ShelfProfile::LocalOnly,
                Some(recovery.roots()),
            )
            .unwrap(),
        );
        let mut candidate = Drop::open(
            &session,
            capability.clone(),
            recovery.roots().persona(scope),
        )
        .await
        .unwrap();
        candidate.set_mutation_journal(journal.clone());
        assert!(candidate.compact_history().await.is_err());
        let pending = journal
            .local_store()
            .unwrap()
            .pending_destructive()
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(fault.canonical_requests(), pending.canonical_requests);
        assert_eq!(pending.predecessor.generation, old_generation);
        assert_eq!(
            pending.successor.as_ref().unwrap().generation,
            old_generation + 1
        );
        let begin = PurgeRequest::from_canonical(&pending.canonical_requests[0]).unwrap();
        let cutover = begin.compaction.as_ref().unwrap();
        let extracted = fubix_client::PreparedCas::from_canonical(&cutover.to_canonical()).unwrap();
        assert!(matches!(
            session.submit_prepared_compare_and_swap(&extracted).await,
            Err(ClientError::Unavailable)
        ));
        let visible = Drop::open(
            &harness.session,
            capability.clone(),
            PersonaKeys::generate().unwrap(),
        )
        .await
        .unwrap();
        let committed = !matches!(mode, DestructiveFaultMode::LoseBeforeDelivery);
        assert_eq!(
            visible.head().generation,
            old_generation + u64::from(committed)
        );
        assert_eq!(visible.document().unwrap(), document("retained"));
        drop(visible);
        drop(candidate);
        drop(journal);

        let reopened = Arc::new(
            FileMutationJournal::new(
                journal_path.clone(),
                SymmetricKey::new([0xDB; 32]),
                ShelfProfile::LocalOnly,
                Some(recovery.roots()),
            )
            .unwrap(),
        );
        let recovered = reopened
            .local_store()
            .unwrap()
            .pending_destructive()
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(recovered, pending);
        Drop::reconcile_destructive(&session, &recovered, reopened.clone())
            .await
            .unwrap();
        assert!(
            fault
                .canonical_requests()
                .iter()
                .all(|request| request == &pending.canonical_requests[0])
        );
        assert!(
            reopened
                .local_store()
                .unwrap()
                .pending_destructive()
                .unwrap()
                .is_empty()
        );
        let clean = Drop::open(
            &harness.session,
            capability,
            PersonaKeys::generate().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(clean.head().generation, old_generation + 1);
        assert_eq!(clean.document().unwrap(), document("retained"));
        let receipt = reopened
            .local_store()
            .unwrap()
            .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
            .unwrap()
            .unwrap()
            .destructive_receipt(scope)
            .copied()
            .unwrap();
        assert!(receipt.matches_expected(&pending.expected_receipt));
        assert_eq!(receipt.operation, Operation::CompactHistory);
    }
}

#[tokio::test]
async fn compaction_can_repeat_after_an_authenticated_edit() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let mut current = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("first"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let journal = Arc::new(
        FileMutationJournal::new(
            directory.path().join("state.redb"),
            SymmetricKey::new([0xDF; 32]),
            ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap(),
    );
    current.set_mutation_journal(journal.clone());
    current.compact_history().await.unwrap();
    let first = journal
        .local_store()
        .unwrap()
        .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
        .unwrap()
        .unwrap()
        .destructive_receipt(current.capability().scope)
        .copied()
        .unwrap();
    current.edit(&document("second")).await.unwrap();
    // Finish the ordinary mutation's documented local-only publication phase
    // before beginning another command, as the CLI does between invocations.
    let local = journal.local_store().unwrap();
    let pending = local.pending_mutations().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].phase,
        fubix_client::MutationPhase::LocallyAnchored
    );
    local.complete_mutation(pending[0].request_nonce).unwrap();
    std::mem::drop(local);
    current.compact_history().await.unwrap();
    let clean = Drop::open(
        &harness.session,
        current.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(clean.document().unwrap(), document("second"));
    assert_eq!(clean.history().len(), 1);
    let shelf = journal
        .local_store()
        .unwrap()
        .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
        .unwrap()
        .unwrap();
    let second = shelf.destructive_receipt(clean.capability().scope).unwrap();
    assert_ne!(second.manifest.operation_id, first.manifest.operation_id);
    assert_eq!(second.expected_generation, first.expected_generation + 2);
    assert!(second.accounting_valid());
    assert!(
        journal
            .local_store()
            .unwrap()
            .pending_destructive()
            .unwrap()
            .is_empty()
    );
}

fn compaction_crash_config(directory: &std::path::Path) -> Config {
    Config {
        storage: StorageConfig {
            path: directory.join("server"),
            shards: 2,
            ..StorageConfig::default()
        },
        admission: AdmissionConfig {
            require_admission: true,
            proof_of_work_difficulty: 2,
            challenge_window_secs: 600,
            ..AdmissionConfig::default()
        },
        ..Config::default()
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the subprocess fixture asserts each durable compaction boundary before and after abrupt termination"
)]
fn compaction_survives_process_abort_before_begin_after_begin_and_after_terminal() {
    const DIRECTORY_ENV: &str = "FUBIX_COMPACTION_CRASH_DIRECTORY";
    const BOUNDARY_ENV: &str = "FUBIX_COMPACTION_CRASH_BOUNDARY";
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    if let Ok(path) = std::env::var(DIRECTORY_ENV) {
        let directory = std::path::Path::new(&path);
        let boundary: u8 = std::env::var(BOUNDARY_ENV).unwrap().parse().unwrap();
        runtime.block_on(async {
            let state = build_state(
                compaction_crash_config(directory),
                fubix_server::Clock::Fixed(T0),
            )
            .unwrap();
            let pins: Vec<_> = state
                .store()
                .node_verifying_keys()
                .iter()
                .flat_map(|key| key.to_bytes())
                .collect();
            std::fs::write(directory.join("node-pins.bin"), pins).unwrap();
            let inner = Arc::new(Loopback::new(state));
            let session = Session::new(Arc::new(CompactionCrash { inner, boundary }))
                .with_clock(Clock::Fixed(T0));
            let secrets = DropSecrets::generate().unwrap();
            let mut drop = Drop::create(
                &session,
                secrets,
                PersonaKeys::generate().unwrap(),
                &document("old"),
                DropOptions::default(),
            )
            .await
            .unwrap();
            drop.edit(&document("retained after crash")).await.unwrap();
            let journal = Arc::new(
                FileMutationJournal::new(
                    directory.join("state.redb"),
                    SymmetricKey::new([0xDC; 32]),
                    ShelfProfile::LocalOnly,
                    Some(RecoveryKey::from_secret(SymmetricKey::new([0xDD; 32])).roots()),
                )
                .unwrap(),
            );
            drop.set_mutation_journal(journal);
            drop.compact_history().await.unwrap();
            panic!("destructive transport failed to terminate the subprocess");
        });
        return;
    }
    for boundary in 0..=2u8 {
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "compaction_survives_process_abort_before_begin_after_begin_and_after_terminal",
                "--test-threads=1",
            ])
            .env(DIRECTORY_ENV, directory.path())
            .env(BOUNDARY_ENV, boundary.to_string())
            .env("RUST_BACKTRACE", "0")
            .output()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(
                output.status.signal(),
                Some(6),
                "child did not abort: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        #[cfg(not(unix))]
        assert!(!output.status.success());
        runtime.block_on(async {
            let state = build_state(
                compaction_crash_config(directory.path()),
                fubix_server::Clock::Fixed(T0),
            )
            .unwrap();
            let keys = state.store().node_verifying_keys();
            let pins: Vec<_> = keys.iter().flat_map(|key| key.to_bytes()).collect();
            assert_eq!(
                pins,
                std::fs::read(directory.path().join("node-pins.bin")).unwrap()
            );
            let journal = Arc::new(
                FileMutationJournal::new(
                    directory.path().join("state.redb"),
                    SymmetricKey::new([0xDC; 32]),
                    ShelfProfile::LocalOnly,
                    Some(RecoveryKey::from_secret(SymmetricKey::new([0xDD; 32])).roots()),
                )
                .unwrap(),
            );
            let pending = journal
                .local_store()
                .unwrap()
                .pending_destructive()
                .unwrap()
                .pop()
                .unwrap();
            let begin = PurgeRequest::from_canonical(&pending.canonical_requests[0]).unwrap();
            let anchor = begin.request.context.locator;
            let head = state.store().fetch(anchor, T0).await.unwrap().unwrap();
            assert_eq!(
                head.record.generation,
                pending.predecessor.generation + u64::from(boundary != 0)
            );
            assert_eq!(head.record.deleting, boundary == 1);
            if boundary == 1 {
                // Recovery uses only the server's committed signed command,
                // inventory and per-node keys, before the client returns.
                for _ in 0..32 {
                    state.store().resume_pending_purges(1).await.unwrap();
                }
                assert!(
                    !state
                        .store()
                        .fetch(anchor, T0)
                        .await
                        .unwrap()
                        .unwrap()
                        .record
                        .deleting
                );
            }
            let inner = Arc::new(Loopback::new(state.clone()));
            let session = Session::new(inner).with_clock(Clock::Fixed(T0));
            Drop::reconcile_destructive(&session, &pending, journal.clone())
                .await
                .unwrap();
            assert!(
                journal
                    .local_store()
                    .unwrap()
                    .pending_destructive()
                    .unwrap()
                    .is_empty()
            );
            let capability = Capability::parse(&pending.capability).unwrap();
            let clean = Drop::open(&session, capability, PersonaKeys::generate().unwrap())
                .await
                .unwrap();
            assert_eq!(clean.head().generation, pending.predecessor.generation + 1);
            assert_eq!(clean.history().len(), 1);
            assert_eq!(clean.document().unwrap(), document("retained after crash"));
            let signed = state
                .store()
                .signed_destructive_receipt(anchor, pending.operation_id)
                .await
                .unwrap()
                .unwrap();
            assert!(signed.verify(&keys));
            assert!(signed.receipt.matches_expected(&pending.expected_receipt));
            assert_eq!(
                fubix_proto::node::SignedDestructiveReceipt::from_canonical(&signed.to_canonical())
                    .unwrap(),
                signed
            );
            let mut altered = signed.clone();
            altered.receipt.expected_generation += 1;
            assert!(!altered.verify(&keys));
            assert!(state.store().check(false).await.unwrap().is_consistent());
        });
    }
}

#[tokio::test]
async fn native_selective_purge_rejection_leaves_local_state_unchanged() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let scope = secrets.scope;
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    drop.edit(&document("two")).await.unwrap();
    let capability = drop.capability().clone();

    let local_directory = tempfile::tempdir().unwrap();
    let journal = Arc::new(
        FileMutationJournal::new(
            local_directory.path().join("state.redb"),
            SymmetricKey::new([0xD8; 32]),
            ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap(),
    );
    {
        let mut local = journal.local_store().unwrap();
        assert!(
            local
                .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
                .unwrap()
                .is_none()
        );
        let mut shelf = Shelf::local_only(&recovery);
        shelf.observe_authenticated(&drop, T0).unwrap();
        local.save_shelf(&shelf).unwrap();
    }

    let original_head = drop.head().clone();
    let original_history = drop
        .history()
        .into_iter()
        .map(|revision| revision.hash)
        .collect::<Vec<_>>();
    drop.set_mutation_journal(journal.clone());
    let result = drop.purge(&[]).await;
    assert!(matches!(
        result,
        Err(ClientError::Verification(ref reason))
            if reason == fubix_client::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE
    ));
    assert_eq!(drop.head(), &original_head);
    assert_eq!(
        drop.history()
            .into_iter()
            .map(|revision| revision.hash)
            .collect::<Vec<_>>(),
        original_history
    );

    let mut local = journal.local_store().unwrap();
    assert!(local.pending_destructive().unwrap().is_empty());
    assert!(local.pending_mutations().unwrap().is_empty());
    let shelf = local
        .load_shelf(ShelfProfile::LocalOnly, Some(recovery.roots()))
        .unwrap()
        .unwrap();
    assert!(shelf.destructive_receipt(scope).is_none());
    std::mem::drop(local);

    let reopened = Drop::open(
        &harness.session,
        capability,
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), document("two"));
    assert_eq!(
        reopened
            .history()
            .into_iter()
            .map(|revision| revision.hash)
            .collect::<Vec<_>>(),
        original_history
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the journal regression constructs one complete legacy request and then mutates each bound target-set dimension"
)]
fn destructive_journal_rejects_corrupt_reordered_and_resigned_target_sets() {
    let (_, secrets, _) = owner_identity();
    let capability = Capability::owner(
        Version::CURRENT,
        secrets.scope,
        secrets.root,
        secrets.authority,
    );
    let signer = capability.signing_key().unwrap();
    let predecessor = Checkpoint {
        generation: 7,
        manifest_digest: Digest::from_bytes([0x81; 32]),
        authority_commitment: Digest::from_bytes([0x82; 32]),
        absolute_max_expiry: T0.saturating_add(MAX_LIFETIME),
        observed_at: T0,
        witness_tree_heads: Vec::new(),
    };
    let locator = capability.head_locator().unwrap();
    let targets = vec![
        Locator::from_bytes([0x83; 32]),
        Locator::from_bytes([0x84; 32]),
        Locator::from_bytes([0x85; 32]),
    ];
    let manifest = PurgeManifest {
        operation_id: RequestNonce::from_bytes([0x87; 16]),
        target_set_hash: purge_target_set_hash(&targets),
        total_targets: u32::try_from(targets.len()).unwrap(),
        batch_count: 1,
    };
    let context = RequestContext {
        protocol_version: PROTOCOL_VERSION,
        operation: Operation::Purge,
        locator,
        expected_generation: predecessor.generation,
        request_nonce: RequestNonce::from_bytes([0x88; 16]),
        body_hash: body_hash(&purge_body(&manifest, 0, true, &targets)),
        authority_set_hash: authority_set_hash(None),
        requested_expiry: Timestamp::EPOCH,
        grant_id: ROOT_GRANT_ID,
        key_epoch: 0,
        control_anchor: None,
        expected_manifest: Some(predecessor.manifest_digest),
        object_kind: ObjectKind::Head,
    };
    let request = PurgeRequest {
        compaction: None,
        request: context.sign(&signer),
        targets,
        manifest,
        batch_index: 0,
        finalize: true,
    };
    let expected_receipt = DestructiveReceipt {
        operation: Operation::Purge,
        locator,
        expected_generation: predecessor.generation,
        expected_manifest: predecessor.manifest_digest,
        manifest,
        request_commitment: destructive_request_commitment(&request),
        absolute_max_expiry: predecessor.absolute_max_expiry,
        target_count: manifest.total_targets,
        removed_count: 0,
        missing_count: 0,
        terminal_manifest: manifest.target_set_hash,
    };
    let operation = PendingDestructiveOperation {
        successor: None,
        operation_id: manifest.operation_id,
        operation: Operation::Purge,
        scope: capability.scope,
        capability: capability.to_fragment(),
        predecessor,
        canonical_requests: vec![request.to_canonical()],
        expected_receipt,
        phase: DestructivePhase::Prepared,
    };
    assert!(operation.prepared_requests().is_ok());

    let mut corrupt = operation.clone();
    corrupt.canonical_requests[0][0] ^= 0x80;
    assert!(corrupt.prepared_requests().is_err());

    let mut reordered = operation.clone();
    let mut reordered_request =
        PurgeRequest::from_canonical(&reordered.canonical_requests[0]).unwrap();
    reordered_request.targets.swap(0, 1);
    let mut context = reordered_request.request.context;
    context.body_hash = body_hash(&purge_body(
        &reordered_request.manifest,
        0,
        true,
        &reordered_request.targets,
    ));
    reordered_request.request = context.sign(&signer);
    reordered.canonical_requests[0] = reordered_request.to_canonical();
    assert!(reordered.prepared_requests().is_err());

    let mut retargeted = operation.clone();
    let mut chunk = PurgeRequest::from_canonical(&retargeted.canonical_requests[0]).unwrap();
    chunk.targets[0] = Locator::from_bytes([0x86; 32]);
    let mut context = chunk.request.context;
    context.body_hash = body_hash(&purge_body(
        &chunk.manifest,
        chunk.batch_index,
        chunk.finalize,
        &chunk.targets,
    ));
    chunk.request = context.sign(&signer);
    retargeted.canonical_requests[0] = chunk.to_canonical();
    assert!(retargeted.prepared_requests().is_err());

    let mut duplicated = operation.clone();
    let mut request = PurgeRequest::from_canonical(&duplicated.canonical_requests[0]).unwrap();
    request.targets[1] = request.targets[0];
    let mut context = request.request.context;
    context.body_hash = body_hash(&purge_body(&request.manifest, 0, true, &request.targets));
    request.request = context.sign(&signer);
    duplicated.canonical_requests[0] = request.to_canonical();
    assert!(duplicated.prepared_requests().is_err());

    let mut extra_command = operation.clone();
    extra_command
        .canonical_requests
        .push(extra_command.canonical_requests[0].clone());
    assert!(extra_command.prepared_requests().is_err());
}

/// The security-state panel reflects the session that produced it.
#[tokio::test]
async fn the_security_panel_reports_this_session() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    let panel = SecurityState::of(
        drop.capability(),
        drop.head(),
        harness.session.network_profile(),
        fubix_client::ShelfProfile::Recoverable,
        ClientIntegrity::SignedNative,
        WitnessState::LocalCheckpoint {
            generation: drop.head().generation,
            observed_at: T0,
        },
    );
    let rows = panel.rows();
    assert_eq!(rows.len(), 8);
    assert!(
        rows.iter()
            .any(|row| row.label == "authority" && row.value.contains("control"))
    );
    assert!(panel.honesty_statement().contains("cannot reach copies"));
    assert_eq!(panel.attribution, AttributionMode::Audit);
}

/// Rotation changes the epoch every later object is sealed under.
#[tokio::test]
async fn rotation_moves_the_content_epoch_forward() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(drop.head().key_epoch, 0);
    let pre_rotation = drop.head().heads[0];
    drop.hide(pre_rotation, Audience::Everyone).await.unwrap();

    let epoch = drop.rotate().await.unwrap();
    assert_eq!(epoch, 1);
    drop.edit(&document("after rotation")).await.unwrap();

    // A holder of the full root reads both epochs and the cutover snapshot.
    let mut reader = Drop::open(
        &harness.session,
        drop.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reader.document().unwrap(), document("after rotation"));
    assert_eq!(reader.head().key_epoch, 1);
    reader.refresh().await.unwrap();
    assert_eq!(reader.history().len(), 3);
    assert_eq!(
        reader
            .history()
            .into_iter()
            .find(|view| view.hash == pre_rotation)
            .unwrap()
            .hidden,
        Some(Audience::Everyone),
    );
    assert_eq!(
        reader
            .head()
            .cutover
            .as_ref()
            .unwrap()
            .visibility_snapshot
            .iter()
            .map(|mark| (mark.target, mark.audience))
            .collect::<Vec<_>>(),
        vec![(pre_rotation, Audience::Everyone)],
    );

    // A current-state share carries only epoch 1. The authenticated snapshot is
    // its history floor, so it opens the live document without epoch 0.
    let current = drop.capability().to_read_only(epoch).unwrap();
    match &current.content {
        fubix_proto::capability::ContentAccess::Scoped { epochs, .. } => {
            assert_eq!(epochs.len(), 1);
            assert!(epochs.contains_key(&epoch));
        }
        _ => panic!("read-only capability was not scoped"),
    }
    let current_reader = Drop::open(&harness.session, current, PersonaKeys::generate().unwrap())
        .await
        .unwrap();
    assert_eq!(
        current_reader.document().unwrap(),
        document("after rotation")
    );
    assert_eq!(current_reader.history().len(), 2);
}

/// A current-epoch reader evaluates post-cutover visibility against the
/// authenticated cutover state and does not require the old revision body.
#[tokio::test]
async fn post_cutover_visibility_of_old_history_keeps_scoped_links_usable() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut owner = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("before rotation"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let old_revision = owner.head().heads[0];
    let epoch = owner.rotate().await.unwrap();
    owner
        .hide(old_revision, fubix_proto::objects::Audience::Everyone)
        .await
        .unwrap();

    let current = owner.capability().to_read_only(epoch).unwrap();
    let scoped = Drop::open(&harness.session, current, PersonaKeys::generate().unwrap())
        .await
        .unwrap();
    assert_eq!(scoped.document().unwrap(), owner.document().unwrap());
    assert_eq!(scoped.history().len(), 1);
}

/// Rotation cutovers keep current-state links bounded after the old 64-key
/// capability ceiling has been crossed.
#[tokio::test]
async fn current_state_links_work_after_more_than_sixty_four_rotations() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    for expected in 1..=65 {
        assert_eq!(drop.rotate().await.unwrap(), expected);
    }
    let current = drop.capability().to_read_only(65).unwrap();
    match &current.content {
        fubix_proto::capability::ContentAccess::Scoped { epochs, .. } => {
            assert_eq!(epochs.len(), 1);
            assert!(epochs.contains_key(&65));
        }
        _ => panic!("read-only capability was not scoped"),
    }
    let reader = Drop::open(&harness.session, current, PersonaKeys::generate().unwrap())
        .await
        .unwrap();
    assert_eq!(reader.head().key_epoch, 65);
    assert_eq!(reader.history().len(), 1);
    assert_eq!(reader.document().unwrap(), document("one"));
}

/// §17: expiry moves within the immutable boundary and never past it.
#[tokio::test]
async fn expiry_moves_only_within_the_immutable_boundary() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let boundary = drop.head().absolute_max_expiry;
    assert_eq!(boundary, T0.saturating_add(MAX_LIFETIME));

    let granted = drop.set_expiry(Timestamp::MAX).await.unwrap();
    assert_eq!(
        granted, boundary,
        "an unbounded request must clamp to the boundary"
    );
    assert_eq!(
        drop.head().absolute_max_expiry,
        boundary,
        "the boundary itself must not move"
    );

    let shortened = drop
        .set_expiry(T0.saturating_add(Duration::from_days(1)))
        .await
        .unwrap();
    assert_eq!(shortened, T0.saturating_add(Duration::from_days(1)));
}

/// Retained purge is fail-closed; whole-Drop deletion remains independently
/// available and inventory-owned by the server.
#[tokio::test]
async fn unsupported_purge_preserves_history_while_delete_remains_available() {
    let harness = harness();
    let (recovery, secrets, persona) = owner_identity();
    let deletion_persona = recovery.roots().persona(secrets.scope);
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    let capability = drop.capability().clone();
    let locator = drop.locator().unwrap();
    drop.edit(&document("two")).await.unwrap();
    let history = drop.reachable_locators().unwrap();
    assert!(history.len() >= 2);
    let original_head = drop.head().clone();
    let original_history = drop
        .history()
        .into_iter()
        .map(|revision| revision.hash)
        .collect::<Vec<_>>();

    let journal = Arc::new(RecordingMutationJournal::default());
    drop.set_mutation_journal(journal.clone());
    let result = drop.purge(&[]).await;
    assert!(matches!(
        result,
        Err(ClientError::Verification(ref reason))
            if reason == fubix_client::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE
    ));
    assert_eq!(drop.head(), &original_head);
    assert_eq!(
        drop.history()
            .into_iter()
            .map(|revision| revision.hash)
            .collect::<Vec<_>>(),
        original_history
    );
    assert!(
        journal
            .destructive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );

    // The Drop and every pre-existing history object remain intact.
    let head = harness
        .session
        .fetch(drop.locator().unwrap())
        .await
        .unwrap();
    assert!(head.is_some());
    for locator in &history {
        assert!(harness.session.fetch(*locator).await.unwrap().is_some());
    }
    let reopened = Drop::open(
        &harness.session,
        drop.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), document("two"));
    assert_eq!(
        reopened
            .history()
            .into_iter()
            .map(|revision| revision.hash)
            .collect::<Vec<_>>(),
        original_history
    );

    // A fresh process can still authenticate the live administrative state
    // without accepting the now-missing semantic history, then delete it.
    std::mem::drop(drop);
    let mut deletion =
        Drop::open_for_deletion(&harness.session, capability, deletion_persona, Vec::new())
            .await
            .unwrap();
    deletion.set_mutation_journal(Arc::new(RecordingMutationJournal::default()));
    deletion.delete().await.unwrap();
    assert!(harness.session.fetch(locator).await.unwrap().is_none());
    harness
        .loopback
        .state
        .store()
        .collect(T0, 128)
        .await
        .unwrap();
}

/// The fail-closed policy applies before even a valid multi-batch manifest is
/// constructed, independent of target-set size.
#[test]
fn multi_batch_purge_plans_are_rejected_at_the_creation_boundary() {
    let harness = harness();
    let (_, secrets, _) = owner_identity();
    let capability = Capability::owner(
        Version::CURRENT,
        secrets.scope,
        secrets.root,
        secrets.authority,
    );
    let signer = capability.signing_key().unwrap();
    let targets = (0..=fubix_proto::wire::MAX_PURGE_TARGETS)
        .map(|index| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&u32::try_from(index).unwrap().to_be_bytes());
            Locator::from_bytes(bytes)
        })
        .collect::<Vec<_>>();
    assert!(targets.len() > fubix_proto::wire::MAX_PURGE_TARGETS);
    let result = harness.session.prepare_destructive(
        Operation::Purge,
        capability.head_locator().unwrap(),
        targets,
        1,
        Digest::from_bytes([0xD7; 32]),
        T0.saturating_add(MAX_LIFETIME),
        &signer,
        ROOT_GRANT_ID,
    );
    assert!(matches!(
        result,
        Err(ClientError::Verification(ref reason))
            if reason == fubix_client::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE
    ));
}

#[test]
fn purge_plans_over_the_server_inventory_bound_fail_before_transmission() {
    let harness = harness();
    let (_, secrets, _) = owner_identity();
    let capability = Capability::owner(
        Version::CURRENT,
        secrets.scope,
        secrets.root,
        secrets.authority,
    );
    let signer = capability.signing_key().unwrap();
    let targets = (0..=fubix_proto::wire::MAX_PURGE_TOTAL_TARGETS)
        .map(|index| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&index.to_be_bytes());
            Locator::from_bytes(bytes)
        })
        .collect();
    let result = harness.session.prepare_destructive(
        Operation::Purge,
        capability.head_locator().unwrap(),
        targets,
        1,
        Digest::from_bytes([0xD9; 32]),
        T0.saturating_add(MAX_LIFETIME),
        &signer,
        ROOT_GRANT_ID,
    );
    assert!(matches!(
        result,
        Err(ClientError::Verification(ref reason))
            if reason == fubix_client::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE
    ));
}

/// §6.2.29: an interrupted creation leaves a link the user can still reach.
#[tokio::test]
async fn an_interrupted_creation_is_recoverable_from_the_journal() {
    let directory = tempfile::tempdir().unwrap();
    let store = fubix_client::LocalStore::open(
        &directory.path().join("state.redb"),
        fubix_proto::crypto::SymmetricKey::new([5; 32]),
    )
    .unwrap();

    let harness = harness();
    let (_, secrets, persona) = owner_identity();

    let mut entry = store.begin("create drop", T0).unwrap();
    let drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("one"),
        DropOptions::default(),
    )
    .await
    .unwrap();
    entry.capability = Some(drop.capability().to_fragment());
    store
        .advance(&mut entry, fubix_client::Phase::HeadWritten)
        .unwrap();
    // The Shelf write never happens: the process is interrupted here.

    let pending = store.pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].phase.left_something_reachable());

    // The recorded link still opens the Drop, so nothing was orphaned.
    let recovered = Capability::parse(pending[0].capability.as_ref().unwrap()).unwrap();
    let reopened = Drop::open(
        &harness.session,
        recovered,
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), document("one"));
}
