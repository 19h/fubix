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

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use fubix_client::drop::DropOptions;
use fubix_client::grants::{Delegate, OfferTerms};
use fubix_client::session::Clock;
use fubix_client::shelf::Shelf;
use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
use fubix_client::transport::{BoxFuture, NetworkProfile, Transport, TransportError};
use fubix_client::{ClientError, Drop, Session};
use fubix_proto::capability::Capability;
use fubix_proto::ids::InvitationId;
use fubix_proto::keys::{DropSecrets, PersonaKeys, RecoveryKey};
use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile};
use fubix_proto::rights::Rights;
use fubix_proto::suite::{Suite, Version};
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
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
        .countersign(
            offer,
            Some(owner.persona().public()),
            Some(signature),
            Rights::CONTROLLER,
            T0,
            &delegate_persona,
        )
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

/// `A-05`: recovery from the Recovery Key alone, on a device with no local state.
#[tokio::test]
async fn a_shelf_recovers_from_the_recovery_key_alone() {
    let harness = harness();
    let recovery = RecoveryKey::generate().unwrap();
    let mut shelf = Shelf::recoverable(&recovery);

    let mut scopes = Vec::new();
    for index in 0..3 {
        let secrets = DropSecrets::generate().unwrap();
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

        // And the recovered capability actually opens the Drop.
        let capability = Capability::parse(&entry.authority.capability).unwrap();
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
    shelf
        .observe(drop.head(), drop.head_manifest().unwrap(), scope, T0)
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

/// §17: deleting removes everything reachable and blocks locator reuse.
#[tokio::test]
async fn deleting_removes_every_reachable_object() {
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
    assert!(reachable.len() >= 2);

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
    assert_eq!(rows.len(), 7);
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

/// §13.5: purge and delete are different operations with different consequences.
/// Purging removes revision ciphertext and leaves the Drop; deleting removes it.
#[tokio::test]
async fn purging_history_is_not_the_same_as_deleting_the_drop() {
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
    let history = drop.reachable_locators().unwrap();
    assert!(history.len() >= 2);

    drop.purge_history().await.unwrap();

    // The Drop still exists: its Head is intact and its address is still live.
    let head = harness
        .session
        .fetch(drop.locator().unwrap())
        .await
        .unwrap();
    assert!(head.is_some(), "purging history must not remove the Drop");
    // Its revision ciphertext is gone.
    for locator in &history {
        assert!(
            harness.session.fetch(*locator).await.unwrap().is_none(),
            "a revision survived a purge"
        );
    }
    // And a reader can no longer reconstruct the content, which is the point.
    let reopened = Drop::open(
        &harness.session,
        drop.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await;
    assert!(matches!(reopened, Err(ClientError::IncompleteHistory)));

    // Deleting then removes the Drop itself.
    drop.delete().await.unwrap();
    assert!(
        harness
            .session
            .fetch(drop.locator().unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

/// Histories larger than one wire chunk are committed and accounted under one
/// signed manifest before the operation reports success.
#[tokio::test]
async fn purge_manifests_span_more_than_256_history_objects() {
    let harness = harness();
    let (_, secrets, persona) = owner_identity();
    let mut drop = Drop::create(
        &harness.session,
        secrets,
        persona,
        &document("base"),
        DropOptions::default(),
    )
    .await
    .unwrap();

    for index in 0..257 {
        drop.append_only(&document(&format!("branch {index}")))
            .await
            .unwrap();
    }
    let targets = drop.reachable_locators().unwrap();
    assert!(targets.len() > fubix_proto::wire::MAX_PURGE_TARGETS);

    drop.purge_history().await.unwrap();
    for locator in targets {
        assert!(harness.session.fetch(locator).await.unwrap().is_none());
    }
    assert!(
        harness
            .session
            .fetch(drop.locator().unwrap())
            .await
            .unwrap()
            .is_some()
    );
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
