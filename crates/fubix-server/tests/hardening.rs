//! Phase 2 server & storage production-hardening regressions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey};
use fubix_proto::ids::{Locator, ROOT_GRANT_ID, RequestNonce};
use fubix_proto::objects::{Discriminator, ObjectHeader, ObjectKind, SealedObject};
use fubix_proto::suite::{PROTOCOL_VERSION, Suite, Version};
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{CasRequest, Operation, RequestContext, body_hash, endpoint};
use fubix_server::api::frame_request;
use fubix_server::config::{AdmissionConfig, LimitsConfig, ShellConfig, StorageConfig};
use fubix_server::{Clock, Config, build_state, ops, router};
use fubix_store::{Store, StoreConfig};
use http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

#[tokio::test]
async fn unauthenticated_cas_on_missing_locator_writes_zero_nonce_records() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        storage: StorageConfig {
            path: dir.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        limits: LimitsConfig {
            failure_latency_floor_ms: 0,
            failure_latency_jitter_ms: 0,
            ..LimitsConfig::default()
        },
        ..Config::default()
    };
    let state = build_state(config, Clock::Fixed(NOW)).unwrap();
    let app = router(&state);

    let signer = SigningKey::from_seed(&SymmetricKey::new([5; 32]));
    let payload = SealedObject {
        header: ObjectHeader {
            version: Version::with_suite(Suite::Classical),
            kind: ObjectKind::CatalogSlot,
            discriminator: Discriminator::from_generation(2),
            key_epoch: 0,
            head_manifest: None,
            child_context: None,
        },
        ciphertext: vec![1, 2, 3, 4],
    };
    let canonical = fubix_proto::codec::Encode::to_canonical(&payload);
    let context = RequestContext {
        protocol_version: PROTOCOL_VERSION,
        operation: Operation::HeadEdit,
        locator: Locator::from_bytes([0xEE; 32]),
        object_kind: ObjectKind::CatalogSlot,
        expected_generation: 1,
        requested_expiry: Timestamp::from_secs(NOW.as_secs() + 3600),
        key_epoch: 0,
        body_hash: body_hash(&canonical),
        authority_set_hash: Digest::default(),
        request_nonce: RequestNonce::from_bytes([0xAA; 16]),
        grant_id: ROOT_GRANT_ID,
        control_anchor: None,
        expected_manifest: None,
    };
    let req = CasRequest {
        request: context.sign(&signer),
        payload,
        authorities: None,
    };
    let body = frame_request(&req).unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(endpoint::CAS)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Advance 25 hours: if a nonce record had been persisted, collect would
    // report nonces_reclaimed > 0.
    let later = Timestamp::from_secs(NOW.as_secs() + 90_000);
    let report = state.store().collect(later, 1024).await.unwrap();
    assert_eq!(
        report.nonces_reclaimed, 0,
        "unauthenticated CAS must not persist 24h nonce rows"
    );
    assert_eq!(report.nonce_claims_reclaimed, 0);
}

#[tokio::test]
async fn idle_collect_does_not_perform_write_commits() {
    let dir = tempfile::tempdir().unwrap();
    let config = StoreConfig::new(dir.path());
    let store = Store::open(&config).unwrap();
    let before = store.stats().commits;
    let report = store.collect(NOW, 1024).await.unwrap();
    assert!(report.is_empty());
    assert_eq!(
        store.stats().commits,
        before,
        "idle collect must not trigger write transactions or fsyncs"
    );
}

#[test]
fn changing_shard_count_fails_closed_via_store_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.shards = 2;
    let store = Store::open(&cfg).unwrap();
    drop(store);

    cfg.shards = 4;
    let err = Store::open(&cfg).unwrap_err();
    assert!(
        err.to_string().contains("shard count"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn shell_blocks_symlink_escape_and_supports_etag_and_gzip() {
    let dir = tempfile::tempdir().unwrap();
    let shell_dir = dir.path().join("web");
    let secret_dir = dir.path().join("outside");
    std::fs::create_dir_all(&shell_dir).unwrap();
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::write(
        shell_dir.join("app.js"),
        "console.log('hello world');\n".repeat(120),
    )
    .unwrap();
    std::fs::write(secret_dir.join("leak.js"), "SECRET").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(secret_dir.join("leak.js"), shell_dir.join("escape.js")).unwrap();

    let config = Config {
        storage: StorageConfig {
            path: dir.path().join("data"),
            shards: 2,
            ..StorageConfig::default()
        },
        shell: ShellConfig {
            directory: Some(shell_dir),
        },
        ..Config::default()
    };
    let state = build_state(config, Clock::Fixed(NOW)).unwrap();
    let app = router(&state);

    // Symlink escaping shell root must return 404.
    #[cfg(unix)]
    {
        let escaped = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/escape.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(escaped.status(), StatusCode::NOT_FOUND);
    }

    // Valid asset returns ETag and gzip when requested.
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app.js")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        first.headers().get(header::CONTENT_ENCODING).unwrap(),
        "gzip"
    );
    let etag = first.headers().get(header::ETAG).unwrap().clone();

    // Conditional request returns 304 Not Modified.
    let cached = app
        .oneshot(
            Request::builder()
                .uri("/app.js")
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn middleware_attaches_security_headers_to_framework_error_responses() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        storage: StorageConfig {
            path: dir.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        limits: LimitsConfig {
            max_body_bytes: 4096,
            ..LimitsConfig::default()
        },
        ..Config::default()
    };
    let state = build_state(config, Clock::Fixed(NOW)).unwrap();
    let app = router(&state);

    let too_large = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(endpoint::FETCH)
                .body(Body::from(vec![0u8; 8192]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        too_large.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    assert!(
        too_large
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
}

#[tokio::test]
async fn ops_endpoints_report_health_and_prometheus_metrics() {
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
    let state = build_state(config, Clock::Fixed(NOW)).unwrap();
    let ops_app = ops::router(state);

    let live = ops_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/livez")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);

    let ready = ops_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);

    let metrics = ops_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics.status(), StatusCode::OK);
    let body = metrics.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.contains("fubix_store_healthy 1"));
    assert!(text.contains("fubix_api_requests_total 0"));
}

#[tokio::test]
async fn backup_restore_and_offline_compaction_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    let backup_dir = dir.path().join("backup");
    let restored_dir = dir.path().join("restored");

    let mut cfg = StoreConfig::new(&src_dir);
    cfg.shards = 2;
    let store = Store::open(&cfg).unwrap();
    store.backup(&backup_dir).await.unwrap();
    drop(store);

    let compact = Store::compact_offline(&cfg).unwrap();
    assert_eq!(compact.shards, 2);

    let restored_shards = Store::restore_offline(&backup_dir, &restored_dir).unwrap();
    assert_eq!(restored_shards, 2);

    let mut restored_cfg = StoreConfig::new(&restored_dir);
    restored_cfg.shards = 2;
    let reopened = Store::open(&restored_cfg).unwrap();
    assert!(reopened.check(false).await.unwrap().is_consistent());
}
