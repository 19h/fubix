//! Integration tests for HTTP transport hardening, clock-skew tolerance,
//! merge validation, and partial-availability Shelf recovery.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use fubix_client::drop::{Drop, DropOptions, merge_documents};
use fubix_client::shelf::Shelf;
use fubix_client::transport::{
    FRAME_PROFILE, HttpConfig, HttpTransport, NetworkProfile, Transport, TransportError,
};
use fubix_client::{Clock, Session};
use fubix_proto::crypto::Digest;
use fubix_proto::ids::Locator;
use fubix_proto::keys::{DropSecrets, PersonaKeys, RecoveryKey};
use fubix_proto::objects::{Document, DocumentFile};
use fubix_proto::padding;
use fubix_proto::time::{Duration, Timestamp};
use fubix_proto::wire::{self, ResponseKind, endpoint};
use fubix_server::config::{AdmissionConfig, StorageConfig};
use fubix_server::{Config, build_state};
use tokio::net::TcpListener;

const T0: Timestamp = Timestamp::from_secs(1_700_000_000);

async fn spawn_router(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn strict_origin_and_socks5h_validation() {
    // IPv6 loopback without port must succeed.
    let v6 = HttpTransport::new(&HttpConfig::new("http://[::1]")).unwrap();
    assert_eq!(v6.origin(), "http://[::1]");
    assert_eq!(v6.profile(), NetworkProfile::Direct);

    // Userinfo, query, fragment, and path prefixes must be refused.
    for bad in [
        "https://user:pass@drop.example",
        "https://drop.example?foo=1",
        "https://drop.example#frag",
        "https://drop.example/prefix",
        "http://drop.example.onion.evil.com",
    ] {
        assert!(
            matches!(
                HttpTransport::new(&HttpConfig::new(bad)),
                Err(TransportError::Config(_))
            ),
            "expected Config error for {bad}"
        );
    }

    // Plain socks5:// (which leaks DNS locally) must be refused; socks5h:// is required.
    for bad_proxy in [
        "socks5://127.0.0.1:9050",
        "http://127.0.0.1:8080",
        "socks4://127.0.0.1:9050",
    ] {
        let cfg = HttpConfig::new("https://drop.example").through_socks(bad_proxy);
        assert!(
            matches!(HttpTransport::new(&cfg), Err(TransportError::Config(_))),
            "expected Config error for proxy {bad_proxy}"
        );
    }

    let ok_proxy =
        HttpConfig::new("https://drop.example").through_socks("socks5h://127.0.0.1:9050");
    let transport = HttpTransport::new(&ok_proxy).unwrap();
    assert_eq!(transport.profile(), NetworkProfile::Socks);
}

#[tokio::test]
async fn oversized_http_response_is_aborted_as_too_large() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // 1. Oversized Content-Length header is rejected before reading the body.
    let app = Router::new().route(
        endpoint::FETCH,
        post(|| async { vec![0u8; (4 << 20) + 4096] }),
    );
    let (origin, handle) = spawn_router(app).await;
    let transport = HttpTransport::new(&HttpConfig::new(origin).with_max_retries(0)).unwrap();
    assert_eq!(
        transport.send(endpoint::FETCH, vec![0; 64]).await,
        Err(TransportError::TooLarge)
    );
    handle.abort();

    // 2. Oversized chunked response (no Content-Length) is aborted mid-stream.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            let chunk = vec![b'A'; 64 * 1024];
            let header = format!("{:x}\r\n", chunk.len());
            for _ in 0..80 {
                if stream.write_all(header.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
    });
    let transport =
        HttpTransport::new(&HttpConfig::new(format!("http://{addr}")).with_max_retries(0)).unwrap();
    assert_eq!(
        transport.send(endpoint::FETCH, vec![0; 64]).await,
        Err(TransportError::TooLarge)
    );
    server.abort();
}

#[tokio::test]
async fn read_only_fetch_retries_transient_503_while_purge_does_not() {
    let fetch_hits = Arc::new(AtomicUsize::new(0));
    let purge_hits = Arc::new(AtomicUsize::new(0));
    let fetch_counter = Arc::clone(&fetch_hits);
    let purge_counter = Arc::clone(&purge_hits);

    let unavailable_frame = wire::frame(FRAME_PROFILE, &ResponseKind::Unavailable).unwrap();
    let app = Router::new()
        .route(
            endpoint::FETCH,
            post(move || {
                let counter = Arc::clone(&fetch_counter);
                let frame = unavailable_frame.clone();
                async move {
                    if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                        StatusCode::SERVICE_UNAVAILABLE.into_response()
                    } else {
                        (StatusCode::OK, frame).into_response()
                    }
                }
            }),
        )
        .route(
            endpoint::PURGE,
            post(move || {
                let counter = Arc::clone(&purge_counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    StatusCode::SERVICE_UNAVAILABLE.into_response()
                }
            }),
        );

    let (origin, handle) = spawn_router(app).await;
    let transport = Arc::new(HttpTransport::new(&HttpConfig::new(origin)).unwrap());
    let session = Session::new(Arc::clone(&transport) as Arc<dyn Transport>);

    // Fetch retries once after initial 503 and receives Ok(None).
    assert_eq!(
        session.fetch(Locator::from_bytes([1; 32])).await.unwrap(),
        None
    );
    assert_eq!(fetch_hits.load(Ordering::SeqCst), 2);

    // Mutating /purge must surface 503 immediately without retrying underneath.
    let err = transport
        .send(
            endpoint::PURGE,
            padding::pad(FRAME_PROFILE, &[0u8; 4]).unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(err, TransportError::Status(503));
    assert_eq!(purge_hits.load(Ordering::SeqCst), 1);
    handle.abort();
}

#[tokio::test]
async fn bounded_clock_skew_does_not_brick_cross_device_reads_or_writes() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        storage: StorageConfig {
            path: dir.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        admission: AdmissionConfig {
            require_admission: false,
            ..AdmissionConfig::default()
        },
        ..Config::default()
    };
    let state = build_state(config, fubix_server::Clock::Fixed(T0)).unwrap();
    let app = fubix_server::router(&state);
    let (origin, handle) = spawn_router(app).await;
    let transport: Arc<dyn Transport> =
        Arc::new(HttpTransport::new(&HttpConfig::new(origin)).unwrap());

    // Writer A is 120 seconds ahead of server & Reader B (within 5 min skew tolerance).
    let writer_session = Session::new(Arc::clone(&transport))
        .with_clock(Clock::Fixed(T0.saturating_add(Duration::from_secs(120))));
    let reader_session = Session::new(Arc::clone(&transport)).with_clock(Clock::Fixed(T0));

    let recovery = RecoveryKey::generate().unwrap();
    let secrets = DropSecrets::generate().unwrap();
    let scope = secrets.scope;
    let doc = Document {
        title: Some("skew test".into()),
        files: vec![DocumentFile::text("note.txt", "hello")],
    };
    let created = Drop::create(
        &writer_session,
        secrets,
        recovery.roots().persona(scope),
        &doc,
        DropOptions::default(),
    )
    .await
    .unwrap();

    // Reader B (clock 120s behind Writer A) opens cleanly AND edits without emitting a backward timestamp.
    let mut reopened = Drop::open(
        &reader_session,
        created.capability().clone(),
        recovery.roots().persona(scope),
    )
    .await
    .unwrap();
    assert_eq!(reopened.document().unwrap(), doc);

    let updated = Document {
        title: Some("skew test".into()),
        files: vec![DocumentFile::text("note.txt", "hello from slower clock")],
    };
    reopened.edit(&updated).await.unwrap();

    // Reopening from Writer A verifies the entire authorization chain cleanly.
    let verified = Drop::open(
        &writer_session,
        created.capability().clone(),
        PersonaKeys::generate().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(verified.document().unwrap(), updated);
    handle.abort();
}

#[test]
fn merge_documents_truncates_long_names_and_disambiguates_collisions() {
    let long_name = format!("{}.txt", "a".repeat(250));
    let left = Document {
        title: None,
        files: vec![DocumentFile::text(&long_name, "left")],
    };
    let right = Document {
        title: None,
        files: vec![DocumentFile::text(&long_name, "right")],
    };
    let merged = merge_documents(&[
        (Digest::from_bytes([1; 32]), left),
        (Digest::from_bytes([2; 32]), right),
    ]);
    assert_eq!(merged.files.len(), 2);
    assert!(merged.validate().is_ok());
    for file in &merged.files {
        assert!(
            file.name.len() <= fubix_proto::objects::document::MAX_NAME_LEN,
            "file name exceeded 255 bytes: {}",
            file.name.len()
        );
    }

    // Two distinct branches sharing the same 8-hex prefix must not silently drop a file.
    let h1 = [0xAA; 32];
    let mut h2 = [0xAA; 32];
    h2[31] = 0xAB;
    let h3 = [0xFF; 32];
    let merged_colliding = merge_documents(&[
        (
            Digest::from_bytes(h1),
            Document {
                title: None,
                files: vec![DocumentFile::text("x.txt", "one")],
            },
        ),
        (
            Digest::from_bytes(h2),
            Document {
                title: None,
                files: vec![DocumentFile::text("x.txt", "two")],
            },
        ),
        (
            Digest::from_bytes(h3),
            Document {
                title: None,
                files: vec![DocumentFile::text("x.txt", "three")],
            },
        ),
    ]);
    assert_eq!(merged_colliding.files.len(), 3);
    assert!(merged_colliding.validate().is_ok());
}

#[tokio::test]
async fn shelf_recovery_skips_deleted_drop_without_aborting_healthy_drops() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        storage: StorageConfig {
            path: dir.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        admission: AdmissionConfig {
            require_admission: false,
            ..AdmissionConfig::default()
        },
        ..Config::default()
    };
    let state = build_state(config, fubix_server::Clock::Fixed(T0)).unwrap();
    let app = fubix_server::router(&state);
    let (origin, handle) = spawn_router(app).await;
    let transport: Arc<dyn Transport> =
        Arc::new(HttpTransport::new(&HttpConfig::new(origin)).unwrap());
    let session = Session::new(transport).with_clock(Clock::Fixed(T0));

    let recovery = RecoveryKey::generate().unwrap();
    let mut shelf = Shelf::recoverable(&recovery);

    let healthy_secrets = DropSecrets::generate().unwrap();
    let healthy_scope = healthy_secrets.scope;
    let healthy = Drop::create(
        &session,
        healthy_secrets,
        recovery.roots().persona(healthy_scope),
        &Document {
            title: Some("healthy".into()),
            files: vec![DocumentFile::text("ok.txt", "alive")],
        },
        DropOptions::default(),
    )
    .await
    .unwrap();
    shelf
        .record(
            healthy.capability(),
            healthy.head(),
            healthy.head_manifest().unwrap(),
            T0,
        )
        .unwrap();

    // Record a second Drop that was never published (or already deleted) into the catalog.
    let dead_secrets = DropSecrets::generate().unwrap();
    let dead_scope = dead_secrets.scope;
    let mut dead = Drop::create(
        &session,
        dead_secrets,
        recovery.roots().persona(dead_scope),
        &Document {
            title: Some("doomed".into()),
            files: vec![DocumentFile::text("bye.txt", "gone")],
        },
        DropOptions::default(),
    )
    .await
    .unwrap();
    shelf
        .record(
            dead.capability(),
            dead.head(),
            dead.head_manifest().unwrap(),
            T0,
        )
        .unwrap();
    shelf.publish(&session).await.unwrap();

    // Delete `dead` directly via local journal without removing it from the remote catalog slot.
    let local_dir = tempfile::tempdir().unwrap();
    let journal = Arc::new(
        fubix_client::FileMutationJournal::new(
            local_dir.path().join("state.redb"),
            fubix_proto::crypto::SymmetricKey::new([0x55; 32]),
            fubix_client::ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap(),
    );
    dead.set_mutation_journal(journal);
    dead.delete().await.unwrap();

    // Recovering from the Recovery Key alone must recover `healthy` and skip `dead`.
    let report = Shelf::recover(&session, &recovery, T0).await.unwrap();
    assert_eq!(report.skipped_unavailable, 1);
    let recovered = report.into_complete().unwrap();
    assert_eq!(recovered.len(), 1);
    assert!(recovered.get(healthy_scope).is_some());
    assert!(recovered.get(dead_scope).is_none());
    handle.abort();
}
