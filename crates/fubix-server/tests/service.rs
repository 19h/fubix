//! End-to-end service tests: the wire protocol, the uniformity rule, and the
//! transport limits, exercised through the real router.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::sync::Arc;

use axum::body::Body;
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::{SigningKey, SymmetricKey, pow};
use fubix_proto::ids::{DropScope, Locator, ROOT_GRANT_ID, RequestNonce};
use fubix_proto::keys::LocatorKey;
use fubix_proto::objects::{
    AuthorizationIntent, AuthorizedOperation, ChildContext, Discriminator, HeadAuthorization,
    HeadCiphertexts, ObjectHeader, ObjectKind, SealedObject,
};
use fubix_proto::padding::Profile;
use fubix_proto::rights::Rights;
use fubix_proto::suite::Version;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{
    Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeManifest, PurgeRequest,
    QuotaRequest, QuotaResponse, RejectionCode, RequestContext, ResponseKind, ServerAuthority,
    SignedRequest, body_hash, endpoint, purge_target_set_hash,
};
use fubix_server::config::{AdmissionConfig, Config, ShellConfig, StorageConfig};
use fubix_server::{AppState, Clock, build_state};
use http::{Request, StatusCode};
use tower::ServiceExt as _;

const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);

fn owner() -> SigningKey {
    SigningKey::from_seed(&SymmetricKey::new([1; 32]))
}

fn config(directory: &tempfile::TempDir) -> Config {
    Config {
        storage: StorageConfig {
            path: directory.path().to_path_buf(),
            shards: 2,
            ..StorageConfig::default()
        },
        admission: AdmissionConfig {
            require_admission: true,
            // Cheap parameters: these tests exercise the binding and the flow,
            // not the cost of the puzzle.
            proof_of_work_difficulty: 4,
            challenge_window_secs: 600,
            ..AdmissionConfig::default()
        },
        ..Config::default()
    }
}

fn state(directory: &tempfile::TempDir) -> AppState {
    build_state(config(directory), Clock::Fixed(T0)).unwrap()
}

async fn call<T: Encode>(state: &AppState, path: &str, value: &T) -> (StatusCode, ResponseKind) {
    let (status, body) = call_raw(
        state,
        path,
        &fubix_server::api::frame_request(value).unwrap(),
    )
    .await;
    (status, fubix_server::api::parse_response(&body).unwrap())
}

async fn call_raw(state: &AppState, path: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .body(Body::from(body.to_vec()))
        .unwrap();
    let response = fubix_server::router(state).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

fn sealed(kind: ObjectKind, generation: u64, content: &str) -> fubix_proto::objects::SealedObject {
    if kind == ObjectKind::Head {
        let selection = body_hash(content.as_bytes());
        let cell = |marker: u8| {
            let mut bytes = vec![marker; fubix_proto::crypto::aead::OVERHEAD];
            bytes[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
            bytes
        };
        let mut selection_cell = vec![0; fubix_proto::crypto::aead::OVERHEAD];
        selection_cell[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
        selection_cell[1..33].copy_from_slice(selection.as_bytes());
        let cells = HeadCiphertexts {
            selected_heads: vec![selection],
            visibility_tip: None,
            generation: {
                let mut bytes = cell(8);
                bytes[1..9].copy_from_slice(&generation.to_be_bytes());
                bytes
            },
            immutable: cell(1),
            selection: selection_cell,
            visibility: cell(3),
            epoch: cell(4),
            expiry: cell(5),
            grants: cell(6),
            witness: cell(7),
            bindings: (0..8).map(|index| cell(20 + index)).collect(),
        };
        let manifest = cells.sign_manifest(
            fubix_proto::ids::DropScope::from_bytes([0x44; 16]),
            Version::CURRENT,
            fubix_proto::objects::AttributionMode::Audit,
            generation,
            (generation > 1).then_some(fubix_proto::crypto::Digest::default()),
            if generation == 1 {
                fubix_proto::objects::HeadChange::Genesis
            } else {
                fubix_proto::objects::HeadChange::Selection
            },
            RequestNonce::from_bytes([generation.to_be_bytes()[7]; 16]),
            None,
            0,
            0,
            0,
            0,
            T0.saturating_add(Duration::from_days(30)),
            T0.saturating_add(MAX_LIFETIME),
            None,
            (generation > 1).then_some(fubix_proto::objects::AuthorizationRef {
                locator: fubix_proto::ids::Locator::from_bytes([0xA1; 32]),
                commitment: fubix_proto::crypto::Digest::from_bytes([0xA2; 32]),
            }),
            fubix_proto::wire::canonical_authority_set_hash(&[ServerAuthority {
                grant_id: ROOT_GRANT_ID,
                grant_hash: fubix_proto::crypto::Digest::default(),
                envelope: None,
                parent_grant_hash: None,
                depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
                public_key: owner().verifying_key(),
                delegate_persona: Some(owner().verifying_key()),
                rights: Rights::CONTROLLER,
                valid_from: Timestamp::EPOCH,
                valid_until: T0.saturating_add(MAX_LIFETIME),
                quota: fubix_proto::objects::GrantQuota::CONTROLLER,
                revoked: false,
            }]),
            ROOT_GRANT_ID,
            &owner(),
        );
        let header = ObjectHeader::new(
            Version::CURRENT,
            ObjectKind::Head,
            0,
            Discriminator::from_generation(generation),
        )
        .with_head_manifest(manifest);
        return SealedObject {
            header,
            ciphertext: cells.to_canonical(),
        };
    }
    let header = ObjectHeader::new(
        Version::CURRENT,
        kind,
        0,
        Discriminator::from_generation(generation),
    );
    fubix_proto::objects::seal(
        header,
        Locator::from_bytes([0xAB; 32]),
        &SymmetricKey::new([0xCD; 32]),
        Profile::PowerOfTwo,
        0,
        &fubix_proto::objects::Document::single("a.txt", content),
    )
    .unwrap()
}

#[expect(
    clippy::too_many_arguments,
    reason = "a request context has nine authenticated fields"
)]
fn context(
    operation: Operation,
    locator: Locator,
    generation: u64,
    nonce: u8,
    expiry: Timestamp,
    body: &[u8],
    key: &SigningKey,
    grant: fubix_proto::ids::GrantId,
) -> SignedRequest {
    context_with_authorities(
        operation, locator, generation, nonce, expiry, body, key, grant, None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "request context fields are authenticated"
)]
fn context_with_authorities(
    operation: Operation,
    locator: Locator,
    generation: u64,
    nonce: u8,
    expiry: Timestamp,
    body: &[u8],
    key: &SigningKey,
    grant: fubix_proto::ids::GrantId,
    authorities: Option<&[ServerAuthority]>,
) -> SignedRequest {
    let sealed = SealedObject::from_canonical(body).ok();
    let expected_manifest = sealed.as_ref().and_then(|sealed| {
        sealed
            .header
            .child_context
            .as_ref()
            .map(|child| child.head_manifest)
            .or_else(|| {
                sealed
                    .header
                    .head_manifest
                    .and_then(|manifest| manifest.previous)
            })
    });
    let object_kind = sealed
        .as_ref()
        .map_or(ObjectKind::Head, |sealed| sealed.header.kind);
    RequestContext {
        protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
        operation,
        locator,
        expected_generation: generation,
        request_nonce: RequestNonce::from_bytes([nonce; 16]),
        body_hash: body_hash(body),
        authority_set_hash: fubix_proto::wire::authority_set_hash(authorities),
        requested_expiry: expiry,
        grant_id: grant,
        key_epoch: 0,
        control_anchor: None,
        expected_manifest,
        object_kind,
    }
    .sign(key)
}

fn manifest(targets: &[Locator]) -> PurgeManifest {
    PurgeManifest {
        operation_id: RequestNonce::from_bytes([0xF0; 16]),
        target_set_hash: purge_target_set_hash(targets),
        total_targets: u32::try_from(targets.len()).unwrap(),
        batch_count: u32::from(!targets.is_empty()),
    }
}

/// The complete object lifecycle over the real endpoints, including the
/// two-round-trip admission handshake.
#[tokio::test]
async fn a_drop_can_be_created_read_updated_and_deleted() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let key = owner();
    let locator = Locator::from_bytes([5; 32]);
    let expiry = T0.saturating_add(Duration::from_days(30));

    // The quota endpoint states the cost before any work is done.
    let (status, quote) = call_raw(
        &state,
        endpoint::QUOTA,
        &fubix_server::api::frame_request(&QuotaRequest::Quote).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let quote: QuotaResponse = fubix_proto::wire::unframe(&quote).unwrap();
    assert!(matches!(
        quote,
        QuotaResponse::ProofOfWork { difficulty: 4, .. }
    ));

    // A create with no admission material is answered with a challenge.
    let payload = sealed(ObjectKind::Head, 1, "first revision");
    let body = payload.to_canonical();
    let authorities = vec![ServerAuthority {
        grant_id: ROOT_GRANT_ID,
        grant_hash: fubix_proto::crypto::Digest::default(),
        envelope: None,
        parent_grant_hash: None,
        depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
        public_key: key.verifying_key(),
        delegate_persona: Some(key.verifying_key()),
        rights: Rights::CONTROLLER,
        valid_from: Timestamp::EPOCH,
        valid_until: T0.saturating_add(MAX_LIFETIME),
        quota: fubix_proto::objects::GrantQuota::CONTROLLER,
        revoked: false,
    }];
    let request = CreateRequest {
        request: context_with_authorities(
            Operation::Create,
            locator,
            0,
            1,
            expiry,
            &body,
            &key,
            ROOT_GRANT_ID,
            Some(&authorities),
        ),
        kind: ObjectKind::Head,
        payload: payload.clone(),
        authorities: authorities.clone(),
        admission: Admission::None,
        control_anchor: None,
    };
    let (_, response) = call(&state, endpoint::CREATE, &request).await;
    let ResponseKind::Challenge(challenge) = response else {
        panic!("expected a challenge, got {response:?}");
    };

    // Solving it admits exactly this creation.
    let solution = pow::solve(&challenge, 8192).expect("solvable at difficulty 4");
    let admitted = CreateRequest {
        admission: Admission::ProofOfWork {
            challenge,
            solution,
        },
        ..request
    };
    let (status, response) = call(&state, endpoint::CREATE, &admitted).await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(
        response,
        ResponseKind::Accepted { generation: 1, .. }
    ));

    // It reads back.
    let (_, response) = call(&state, endpoint::FETCH, &FetchRequest { locator }).await;
    let ResponseKind::Object(object) = response else {
        panic!("expected the object")
    };
    assert_eq!(object.generation, 1);
    assert_eq!(object.payload, payload);
    assert_eq!(object.absolute_max_expiry, T0.saturating_add(MAX_LIFETIME));

    // A non-semantic expiry update needs no child transition certificate. The
    // semantic edit path is exercised end-to-end by the client protocol suite.
    let shortened = Timestamp::from_secs(expiry.as_secs().saturating_sub(3600));
    let mut next = payload.clone();
    let mut cells = HeadCiphertexts::from_canonical(&next.ciphertext).unwrap();
    cells.generation[1..9].copy_from_slice(&2u64.to_be_bytes());
    *cells.expiry.last_mut().unwrap() ^= 1;
    let predecessor = payload.header.head_manifest.unwrap();
    let scope = DropScope::from_bytes([0x44; 16]);
    let authorized_operation = AuthorizedOperation::Expiry;
    let intent = AuthorizationIntent {
        version: Version::CURRENT,
        scope,
        operation: authorized_operation,
        predecessor_manifest: predecessor.commitment(),
        predecessor_generation: 1,
        successor_generation: 2,
        predecessor_policy: predecessor.authority_commitment,
        successor_policy: predecessor.authority_commitment,
        required_right: authorized_operation.required_right().normalize(),
        authorizer: ROOT_GRANT_ID,
        authorizer_key: key.verifying_key(),
        authorized_at: T0,
        previous: None,
        semantic_transition: None,
        predecessor_key_epoch: 0,
        successor_key_epoch: 0,
        predecessor_lineage: 0,
        successor_lineage: 0,
        predecessor_policy_epoch: 0,
        successor_policy_epoch: 0,
        predecessor_revocation_epoch: 0,
        successor_revocation_epoch: 0,
        nonce: RequestNonce::from_bytes([0xA0; 16]),
    };
    let locator_key = LocatorKey::from_secret(SymmetricKey::new([0xA3; 32]));
    let authorization_ref = intent.reference(locator_key.authorization(intent.commitment()));
    next.header.head_manifest = Some(cells.sign_manifest(
        scope,
        Version::CURRENT,
        fubix_proto::objects::AttributionMode::Audit,
        2,
        Some(predecessor.commitment()),
        fubix_proto::objects::HeadChange::Expiry,
        RequestNonce::from_bytes([2; 16]),
        None,
        0,
        0,
        0,
        0,
        shortened,
        T0.saturating_add(MAX_LIFETIME),
        predecessor.transition,
        Some(authorization_ref),
        predecessor.authority_commitment,
        ROOT_GRANT_ID,
        &key,
    ));
    next.header.discriminator = Discriminator::from_generation(2);
    next.ciphertext = cells.to_canonical();
    let successor = next.header.head_manifest.unwrap();
    let authorization = HeadAuthorization::sign(
        intent,
        predecessor,
        successor,
        authorities.clone(),
        authorities.clone(),
        fubix_proto::objects::PolicyTransitionEvidence::None,
        &key,
    );
    let grant_commitment =
        fubix_proto::objects::GrantRecord::from_server_authority(&authorities[0])
            .attribution_commitment();
    let authorization_sealed = fubix_proto::objects::seal_authorization(
        ObjectHeader::new(
            Version::CURRENT,
            ObjectKind::HeadAuthorization,
            0,
            Discriminator::from_id(intent.nonce.to_bytes()),
        )
        .with_child_context(ChildContext {
            anchor: locator,
            scope,
            head_manifest: predecessor.commitment(),
            head_generation: 1,
            grant_id: ROOT_GRANT_ID,
            grant_commitment,
            semantic: None,
        }),
        authorization_ref.locator,
        &locator_key,
        &authorization,
    )
    .unwrap();
    let authorization_body = authorization_sealed.to_canonical();
    let authorization_create = CreateRequest {
        request: RequestContext {
            protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
            operation: Operation::Create,
            locator: authorization_ref.locator,
            expected_generation: 1,
            request_nonce: RequestNonce::from_bytes([0xA4; 16]),
            body_hash: body_hash(&authorization_body),
            authority_set_hash: fubix_proto::wire::authority_set_hash(Some(&[])),
            requested_expiry: expiry,
            grant_id: ROOT_GRANT_ID,
            key_epoch: 0,
            control_anchor: Some(locator),
            expected_manifest: Some(predecessor.commitment()),
            object_kind: ObjectKind::HeadAuthorization,
        }
        .sign(&key),
        kind: ObjectKind::HeadAuthorization,
        payload: authorization_sealed,
        authorities: Vec::new(),
        admission: Admission::None,
        control_anchor: Some(locator),
    };
    let (_, response) = call(&state, endpoint::CREATE, &authorization_create).await;
    let ResponseKind::Challenge(challenge) = response else {
        panic!("expected an authorization-object challenge, got {response:?}");
    };
    let solution = pow::solve(&challenge, 8192).expect("solvable at difficulty 4");
    let authorization_create = CreateRequest {
        admission: Admission::ProofOfWork {
            challenge,
            solution,
        },
        ..authorization_create
    };
    let (_, response) = call(&state, endpoint::CREATE, &authorization_create).await;
    assert!(
        matches!(response, ResponseKind::Accepted { .. }),
        "authorization proof fixture rejected: {response:?}"
    );

    let next_body = next.to_canonical();
    let cas = CasRequest {
        request: context(
            Operation::HeadExpiry,
            locator,
            1,
            2,
            shortened,
            &next_body,
            &key,
            ROOT_GRANT_ID,
        ),
        payload: next.clone(),
        authorities: None,
    };
    let (_, response) = call(&state, endpoint::CAS, &cas).await;
    assert!(matches!(
        response,
        ResponseKind::Accepted { generation: 2, .. }
    ));

    let (_, response) = call(&state, endpoint::FETCH, &FetchRequest { locator }).await;
    let ResponseKind::Object(object) = response else {
        panic!("expected the object")
    };
    assert_eq!(object.payload, next);

    // A custom client cannot bypass the retained-purge safety policy by
    // invoking the RPC directly. The live Head is unchanged.
    let targets = vec![Locator::from_bytes([0x42; 32])];
    let retained_manifest = manifest(&targets);
    let retained_body = fubix_proto::wire::purge_body(&retained_manifest, 0, true, &targets);
    let retained_purge = PurgeRequest {
        compaction: None,
        request: RequestContext {
            protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
            operation: Operation::Purge,
            locator,
            expected_generation: 2,
            request_nonce: RequestNonce::from_bytes([0x42; 16]),
            body_hash: body_hash(&retained_body),
            authority_set_hash: fubix_proto::wire::authority_set_hash(None),
            requested_expiry: Timestamp::EPOCH,
            grant_id: ROOT_GRANT_ID,
            key_epoch: 0,
            control_anchor: None,
            expected_manifest: Some(next.header.head_manifest.unwrap().commitment()),
            object_kind: ObjectKind::Head,
        }
        .sign(&key),
        targets,
        manifest: retained_manifest,
        batch_index: 0,
        finalize: true,
    };
    let (_, response) = call(&state, endpoint::PURGE, &retained_purge).await;
    assert_eq!(response, ResponseKind::Unavailable);
    let (_, response) = call(&state, endpoint::FETCH, &FetchRequest { locator }).await;
    assert!(matches!(response, ResponseKind::Object(_)));

    // And it deletes, after which it is simply unavailable.
    let delete_manifest = manifest(&[]);
    let delete_body = fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]);
    let purge = PurgeRequest {
        compaction: None,
        request: RequestContext {
            protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
            operation: Operation::Delete,
            locator,
            expected_generation: 2,
            request_nonce: RequestNonce::from_bytes([3; 16]),
            body_hash: body_hash(&delete_body),
            authority_set_hash: fubix_proto::wire::authority_set_hash(None),
            requested_expiry: Timestamp::EPOCH,
            grant_id: ROOT_GRANT_ID,
            key_epoch: 0,
            control_anchor: None,
            expected_manifest: Some(next.header.head_manifest.unwrap().commitment()),
            object_kind: ObjectKind::Head,
        }
        .sign(&key),
        targets: Vec::new(),
        manifest: delete_manifest,
        batch_index: 0,
        finalize: true,
    };
    let (_, response) = call(&state, endpoint::PURGE, &purge).await;
    assert!(matches!(response, ResponseKind::Terminal(_)));

    let (_, response) = call(&state, endpoint::FETCH, &FetchRequest { locator }).await;
    assert_eq!(response, ResponseKind::Unavailable);
}

/// `R-ERROR-01`: every denial is the same status, the same bytes, and the same
/// length, and none of them is fast enough to distinguish by stopwatch.
#[tokio::test]
async fn denials_are_indistinguishable_in_status_content_and_length() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let key = owner();
    let stranger = SigningKey::from_seed(&SymmetricKey::new([200; 32]));
    let expiry = T0.saturating_add(Duration::from_days(30));

    // A live object, so one of the four cases is "unauthorized" rather than "missing".
    let live = Locator::from_bytes([60; 32]);
    let payload = sealed(ObjectKind::Head, 1, "live");
    let body = payload.to_canonical();
    let authorities = vec![ServerAuthority {
        grant_id: ROOT_GRANT_ID,
        grant_hash: fubix_proto::crypto::Digest::default(),
        envelope: None,
        parent_grant_hash: None,
        depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
        public_key: key.verifying_key(),
        delegate_persona: Some(key.verifying_key()),
        rights: Rights::CONTROLLER,
        valid_from: Timestamp::EPOCH,
        valid_until: T0.saturating_add(MAX_LIFETIME),
        quota: fubix_proto::objects::GrantQuota::CONTROLLER,
        revoked: false,
    }];
    let challenge = state
        .admission()
        .challenge_for_size(live, body_hash(&body), body.len(), T0);
    let solution = pow::solve(&challenge, 8192).unwrap();
    let (_, created) = call(
        &state,
        endpoint::CREATE,
        &CreateRequest {
            request: context_with_authorities(
                Operation::Create,
                live,
                0,
                1,
                expiry,
                &body,
                &key,
                ROOT_GRANT_ID,
                Some(&authorities),
            ),
            kind: ObjectKind::Head,
            payload,
            authorities,
            admission: Admission::ProofOfWork {
                challenge,
                solution,
            },
            control_anchor: None,
        },
    )
    .await;
    assert!(matches!(created, ResponseKind::Accepted { .. }));

    let next = sealed(ObjectKind::Head, 2, "attempt");
    let next_body = next.to_canonical();

    let missing = Locator::from_bytes([61; 32]);
    let delete_manifest = manifest(&[]);
    let cases = [
        // A fetch of a locator that never existed.
        (
            "fetch-missing",
            endpoint::FETCH,
            fubix_server::api::frame_request(&FetchRequest { locator: missing }).unwrap(),
        ),
        // A write to a locator that never existed.
        (
            "cas-missing",
            endpoint::CAS,
            fubix_server::api::frame_request(&CasRequest {
                request: context(
                    Operation::HeadEdit,
                    missing,
                    1,
                    10,
                    expiry,
                    &next_body,
                    &key,
                    ROOT_GRANT_ID,
                ),
                payload: next.clone(),
                authorities: None,
            })
            .unwrap(),
        ),
        // A write to a live object by a key it does not know.
        (
            "cas-unauthorized",
            endpoint::CAS,
            fubix_server::api::frame_request(&CasRequest {
                request: context(
                    Operation::HeadEdit,
                    live,
                    1,
                    11,
                    expiry,
                    &next_body,
                    &stranger,
                    ROOT_GRANT_ID,
                ),
                payload: next.clone(),
                authorities: None,
            })
            .unwrap(),
        ),
        // A delete of a live object by a key it does not know.
        (
            "delete-unauthorized",
            endpoint::PURGE,
            fubix_server::api::frame_request(&PurgeRequest {
                compaction: None,
                request: context(
                    Operation::Delete,
                    live,
                    1,
                    12,
                    expiry,
                    &fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]),
                    &stranger,
                    ROOT_GRANT_ID,
                ),
                targets: Vec::new(),
                manifest: delete_manifest,
                batch_index: 0,
                finalize: true,
            })
            .unwrap(),
        ),
    ];

    let mut observed: Vec<(StatusCode, Vec<u8>)> = Vec::new();
    for (name, path, body) in cases {
        let started = std::time::Instant::now();
        let (status, bytes) = call_raw(&state, path, &body).await;
        let elapsed = started.elapsed();
        assert_eq!(
            fubix_server::api::parse_response(&bytes).unwrap(),
            ResponseKind::Unavailable,
            "{name}"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(20),
            "{name} returned in {elapsed:?}, below the failure latency floor"
        );
        observed.push((status, bytes));
    }

    for pair in observed.windows(2) {
        assert_eq!(pair[0].0, pair[1].0, "denials must share a status");
        assert_eq!(pair[0].1, pair[1].1, "denials must be byte-identical");
    }

    // And the live object is untouched by any of it.
    let (_, response) = call(&state, endpoint::FETCH, &FetchRequest { locator: live }).await;
    let ResponseKind::Object(object) = response else {
        panic!("the live object was disturbed")
    };
    assert_eq!(object.generation, 1);
}

/// A frame that is not a frame is a transport fault, distinguishable from any
/// answer about an object precisely because it says nothing about one.
#[tokio::test]
async fn malformed_frames_are_rejected_without_touching_storage() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);

    for body in [
        vec![],
        vec![0u8; 3],
        vec![0xFF; 4096],
        b"not a frame at all".to_vec(),
    ] {
        let (status, _) = call_raw(&state, endpoint::FETCH, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        state.store().stats().fetches,
        0,
        "a malformed frame must not reach the store"
    );
}

/// Every response carries the headers that keep the origin from leaking, and
/// none of them permits inline code.
#[tokio::test]
async fn responses_carry_the_hardening_headers() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let request = Request::builder()
        .method("POST")
        .uri(endpoint::FETCH)
        .body(Body::from(
            fubix_server::api::frame_request(&FetchRequest {
                locator: Locator::from_bytes([1; 32]),
            })
            .unwrap(),
        ))
        .unwrap();
    let response = fubix_server::router(&state).oneshot(request).await.unwrap();
    let headers = response.headers();

    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/octet-stream"
    );
    assert!(
        headers
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.starts_with("default-src 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    // No compression: padded lengths must survive the transport (§20.3).
    assert!(headers.get("content-encoding").is_none());
}

/// The body limit is a hard bound, not a suggestion.
#[tokio::test]
async fn oversized_bodies_are_refused_by_the_transport() {
    let directory = tempfile::tempdir().unwrap();
    let mut configuration = config(&directory);
    configuration.limits.max_body_bytes = 8192;
    let state = build_state(configuration, Clock::Fixed(T0)).unwrap();

    let (status, _) = call_raw(&state, endpoint::FETCH, &vec![0u8; 16_384]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// The admission challenge is bound to the object, so a solution cannot be
/// harvested once and spent many times.
#[tokio::test]
async fn an_admission_solution_admits_exactly_one_object() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let key = owner();
    let expiry = T0.saturating_add(Duration::from_days(30));
    let authorities = vec![ServerAuthority {
        grant_id: ROOT_GRANT_ID,
        grant_hash: fubix_proto::crypto::Digest::default(),
        envelope: None,
        parent_grant_hash: None,
        depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
        public_key: key.verifying_key(),
        delegate_persona: Some(key.verifying_key()),
        rights: Rights::CONTROLLER,
        valid_from: Timestamp::EPOCH,
        valid_until: T0.saturating_add(MAX_LIFETIME),
        quota: fubix_proto::objects::GrantQuota::CONTROLLER,
        revoked: false,
    }];

    let first = Locator::from_bytes([70; 32]);
    let payload = sealed(ObjectKind::Head, 1, "one");
    let body = payload.to_canonical();
    let challenge = state
        .admission()
        .challenge_for_size(first, body_hash(&body), body.len(), T0);
    let solution = pow::solve(&challenge, 8192).unwrap();
    let admission = Admission::ProofOfWork {
        challenge,
        solution,
    };

    let (_, accepted) = call(
        &state,
        endpoint::CREATE,
        &CreateRequest {
            request: context_with_authorities(
                Operation::Create,
                first,
                0,
                1,
                expiry,
                &body,
                &key,
                ROOT_GRANT_ID,
                Some(&authorities),
            ),
            kind: ObjectKind::Head,
            payload: payload.clone(),
            authorities: authorities.clone(),
            admission: admission.clone(),
            control_anchor: None,
        },
    )
    .await;
    assert!(matches!(accepted, ResponseKind::Accepted { .. }));

    // The same solution, a different object: a fresh puzzle, not an admission.
    let second = Locator::from_bytes([71; 32]);
    let (_, response) = call(
        &state,
        endpoint::CREATE,
        &CreateRequest {
            request: context_with_authorities(
                Operation::Create,
                second,
                0,
                2,
                expiry,
                &body,
                &key,
                ROOT_GRANT_ID,
                Some(&authorities),
            ),
            kind: ObjectKind::Head,
            payload,
            authorities,
            admission,
            control_anchor: None,
        },
    )
    .await;
    assert!(
        matches!(response, ResponseKind::Challenge(_)),
        "got {response:?}"
    );
}

/// The shell serves only what it is configured to serve, and nothing above it.
#[tokio::test]
async fn the_shell_serves_only_known_assets() {
    let directory = tempfile::tempdir().unwrap();
    let assets = tempfile::tempdir().unwrap();
    std::fs::write(assets.path().join("index.html"), "<p>shell</p>").unwrap();
    std::fs::write(assets.path().join("app.js"), "// shell").unwrap();
    std::fs::write(assets.path().join("secret.env"), "KEY=1").unwrap();

    let mut configuration = config(&directory);
    configuration.shell = ShellConfig {
        directory: Some(assets.path().to_path_buf()),
    };
    let state = build_state(configuration, Clock::Fixed(T0)).unwrap();

    let get = |uri: &str| {
        let state = state.clone();
        let uri = uri.to_owned();
        async move {
            let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
            fubix_server::router(&state).oneshot(request).await.unwrap()
        }
    };

    let index = get("/").await;
    assert_eq!(index.status(), StatusCode::OK);
    assert_eq!(
        index.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert!(
        index
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );

    assert_eq!(get("/app.js").await.status(), StatusCode::OK);
    // An unknown extension is not served at all.
    assert_eq!(get("/secret.env").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(get("/missing.js").await.status(), StatusCode::NOT_FOUND);
}

/// With no shell configured, the service exposes nothing but its API.
#[tokio::test]
async fn without_a_shell_only_the_api_exists() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let request = Request::builder().uri("/").body(Body::empty()).unwrap();
    let response = fubix_server::router(&state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// The service accepts real connections and speaks HTTP over a real socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_service_answers_on_a_real_socket() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let (stop, wait) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(async move {
        fubix_server::serve(state, listener, async {
            let _ = wait.await;
        })
        .await
    });

    let body = fubix_server::api::frame_request(&QuotaRequest::Quote).unwrap();
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint::QUOTA,
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let separator = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&raw[..separator]).to_string();
    assert!(headers.starts_with("HTTP/1.1 200 OK"), "{headers}");
    assert!(
        headers
            .to_lowercase()
            .contains("referrer-policy: no-referrer")
    );

    let payload = &raw[separator + 4..];
    let quote: QuotaResponse = fubix_proto::wire::unframe(payload).unwrap();
    assert!(matches!(quote, QuotaResponse::ProofOfWork { .. }));

    let _ = stop.send(());
    served.await.unwrap().unwrap();
}

/// A rejection an authorized client may see is specific; everyone else sees the
/// uniform answer.
#[tokio::test]
async fn an_authorized_client_receives_a_specific_conflict() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let key = owner();
    let locator = Locator::from_bytes([80; 32]);
    let expiry = T0.saturating_add(Duration::from_days(30));

    let payload = sealed(ObjectKind::Head, 1, "one");
    let body = payload.to_canonical();
    let challenge = state
        .admission()
        .challenge_for_size(locator, body_hash(&body), body.len(), T0);
    let solution = pow::solve(&challenge, 8192).unwrap();
    let authorities = vec![ServerAuthority {
        grant_id: ROOT_GRANT_ID,
        grant_hash: fubix_proto::crypto::Digest::default(),
        envelope: None,
        parent_grant_hash: None,
        depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
        public_key: key.verifying_key(),
        delegate_persona: Some(key.verifying_key()),
        rights: Rights::CONTROLLER,
        valid_from: Timestamp::EPOCH,
        valid_until: T0.saturating_add(MAX_LIFETIME),
        quota: fubix_proto::objects::GrantQuota::CONTROLLER,
        revoked: false,
    }];
    call(
        &state,
        endpoint::CREATE,
        &CreateRequest {
            request: context_with_authorities(
                Operation::Create,
                locator,
                0,
                1,
                expiry,
                &body,
                &key,
                ROOT_GRANT_ID,
                Some(&authorities),
            ),
            kind: ObjectKind::Head,
            payload,
            authorities,
            admission: Admission::ProofOfWork {
                challenge,
                solution,
            },
            control_anchor: None,
        },
    )
    .await;

    // A stale generation from a key the object knows: a conflict, stated plainly.
    let next = sealed(ObjectKind::Head, 100, "two");
    let next_body = next.to_canonical();
    let (_, response) = call(
        &state,
        endpoint::CAS,
        &CasRequest {
            request: context(
                Operation::HeadEdit,
                locator,
                99,
                2,
                expiry,
                &next_body,
                &key,
                ROOT_GRANT_ID,
            ),
            payload: next,
            authorities: None,
        },
    )
    .await;
    assert_eq!(response, ResponseKind::Rejected(RejectionCode::Conflict));
}

/// A configuration that promises something it cannot deliver never starts.
#[test]
fn a_non_durable_configuration_refuses_to_start() {
    let directory = tempfile::tempdir().unwrap();
    let mut configuration = config(&directory);
    configuration.storage.durable = false;
    assert!(build_state(configuration, Clock::System).is_err());
}

/// The store handle is shared, not copied, so stats reflect the whole service.
#[tokio::test]
async fn state_shares_one_store() {
    let directory = tempfile::tempdir().unwrap();
    let state = state(&directory);
    let handle: Arc<fubix_store::Store> = state.store_handle();
    call(
        &state,
        endpoint::FETCH,
        &FetchRequest {
            locator: Locator::from_bytes([1; 32]),
        },
    )
    .await;
    assert_eq!(handle.stats().fetches, 1);
}
