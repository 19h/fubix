//! End-to-end integration tests for `fubix-witnessd`: durable append-only
//! Merkle log, restart persistence, 2-of-2 hardened witness quorum, gossip
//! equivocation detection, and malformed request rejection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::body::Body;
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::Digest;
use fubix_proto::objects::WitnessCheckpoint;
use fubix_proto::time::Timestamp;
use fubix_proto::witness::{
    GossipComparison, MerkleLog, SignedTreeHead, WitnessPolicy, compare_gossip, verify_consistency,
};
use fubix_witness::server::router;
use fubix_witness::store::WitnessStore;
use fubix_witness::wire::{
    ConsistencyRequest, ConsistencyResponse, ENDPOINT_CONSISTENCY, ENDPOINT_LIVEZ, ENDPOINT_READYZ,
    ENDPOINT_STH, ENDPOINT_SUBMIT, SubmitRequest,
};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn post_cbor(app: axum::Router, uri: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/octet-stream")
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

async fn get_bytes(app: axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test exercises two independent witnesses, restart, consistency, and equivocation"
)]
#[tokio::test]
async fn two_independent_witnesses_satisfy_hardened_quorum_and_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db1 = dir.path().join("w1").join("witness.redb");
    let key1 = dir.path().join("w1").join("witness.key");
    let db2 = dir.path().join("w2").join("witness.redb");
    let key2 = dir.path().join("w2").join("witness.key");

    let pk1 = WitnessStore::init_key_file(&key1).unwrap();
    let pk2 = WitnessStore::init_key_file(&key2).unwrap();
    assert_ne!(pk1, pk2);

    let store1 = Arc::new(WitnessStore::open(&db1, Some(&key1)).unwrap());
    let store2 = Arc::new(WitnessStore::open(&db2, Some(&key2)).unwrap());
    assert_eq!(store1.verifying_key(), pk1);
    assert_eq!(store2.verifying_key(), pk2);

    let app1 = router(Arc::clone(&store1), 32);
    let app2 = router(Arc::clone(&store2), 32);

    // Health endpoints report ready.
    let (live_status, _) = get_bytes(app1.clone(), ENDPOINT_LIVEZ).await;
    assert_eq!(live_status, StatusCode::OK);
    let (ready_status, ready_body) = get_bytes(app1.clone(), ENDPOINT_READYZ).await;
    assert_eq!(ready_status, StatusCode::OK);
    let ready_json: serde_json::Value = serde_json::from_slice(&ready_body).unwrap();
    assert_eq!(ready_json["ready"], true);
    assert_eq!(ready_json["tree_size"], 0);

    let manifest_gen = 4u64;
    let manifest_digest = Digest::from_bytes([0x33; 32]);
    let submit = SubmitRequest {
        manifest_generation: manifest_gen,
        manifest_digest,
        prior_tree_size: None,
    };

    let (s1, b1) = post_cbor(app1.clone(), ENDPOINT_SUBMIT, submit.to_canonical()).await;
    let (s2, b2) = post_cbor(app2.clone(), ENDPOINT_SUBMIT, submit.to_canonical()).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);

    let cp1 = WitnessCheckpoint::from_canonical(&b1).unwrap();
    let cp2 = WitnessCheckpoint::from_canonical(&b2).unwrap();
    assert!(cp1.verify_for(manifest_gen, manifest_digest, pk1, None));
    assert!(cp2.verify_for(manifest_gen, manifest_digest, pk2, None));

    // Verify 2-of-2 hardened witness quorum policy.
    let policy = WitnessPolicy::hardened(vec![pk1, pk2], 2).unwrap();
    let quorum = policy.verify(
        &[cp1.clone(), cp2.clone()],
        manifest_gen,
        manifest_digest,
        &[],
    );
    assert!(quorum.accepted());
    assert_eq!(quorum.verified, 2);

    // Close and reopen witness 1, submit a second manifest with consistency proof.
    drop(app1);
    drop(store1);
    let reopened = Arc::new(WitnessStore::open(&db1, Some(&key1)).unwrap());
    assert_eq!(reopened.tree_size(), 1);
    let app1_reopened = router(Arc::clone(&reopened), 32);

    let (sth_status, sth_bytes) = get_bytes(app1_reopened.clone(), ENDPOINT_STH).await;
    assert_eq!(sth_status, StatusCode::OK);
    let sth_after_restart = SignedTreeHead::from_canonical(&sth_bytes).unwrap();
    assert_eq!(sth_after_restart, cp1.tree_head);

    let submit2 = SubmitRequest {
        manifest_generation: 5,
        manifest_digest: Digest::from_bytes([0x44; 32]),
        prior_tree_size: Some(cp1.tree_head.tree_size),
    };
    let (s1_next, b1_next) = post_cbor(
        app1_reopened.clone(),
        ENDPOINT_SUBMIT,
        submit2.to_canonical(),
    )
    .await;
    assert_eq!(s1_next, StatusCode::OK);
    let cp1_next = WitnessCheckpoint::from_canonical(&b1_next).unwrap();
    assert!(cp1_next.verify_for(5, Digest::from_bytes([0x44; 32]), pk1, Some(&cp1.tree_head)));

    // Dedicated consistency endpoint proves extension from size 1 -> 2.
    let (c_status, c_bytes) = post_cbor(
        app1_reopened.clone(),
        ENDPOINT_CONSISTENCY,
        ConsistencyRequest { old_size: 1 }.to_canonical(),
    )
    .await;
    assert_eq!(c_status, StatusCode::OK);
    let consistency = ConsistencyResponse::from_canonical(&c_bytes).unwrap();
    assert!(verify_consistency(
        cp1.tree_head.tree_size,
        cp1.tree_head.root,
        consistency.tree_head.tree_size,
        consistency.tree_head.root,
        &consistency.proof,
    ));
    assert_eq!(
        compare_gossip(&cp1.tree_head, &consistency.tree_head, &consistency.proof),
        GossipComparison::Consistent
    );

    // Equivocation detection: a conflicting root at the same size fails gossip.
    let mut forked_log = MerkleLog::new();
    forked_log.append(b"equivocating-entry");
    let key1_bytes = std::fs::read(&key1).unwrap();
    let signer1 = fubix_proto::crypto::SigningKey::from_seed(
        &fubix_proto::crypto::SymmetricKey::from_slice(&key1_bytes).unwrap(),
    );
    let forked_sth = forked_log.sign(&signer1, Timestamp::from_secs(1_700_000_500));
    assert_eq!(
        compare_gossip(&cp1.tree_head, &forked_sth, &[]),
        GossipComparison::Equivocation
    );

    // Malformed payloads and out-of-range sizes fail closed with 400.
    let (bad_submit, _) = post_cbor(app1_reopened.clone(), ENDPOINT_SUBMIT, b"junk".to_vec()).await;
    assert_eq!(bad_submit, StatusCode::BAD_REQUEST);
    let (bad_range, _) = post_cbor(
        app1_reopened,
        ENDPOINT_CONSISTENCY,
        ConsistencyRequest { old_size: 99 }.to_canonical(),
    )
    .await;
    assert_eq!(bad_range, StatusCode::BAD_REQUEST);
}
