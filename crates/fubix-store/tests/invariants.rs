//! Executable falsification probes for the storage invariants.
//!
//! §23 of the architecture lists an assumption register with a probe for each
//! assumption. The probes that a storage layer can actually run are implemented
//! here as tests, named for the requirement or probe they discharge, so that a
//! regression in any of them is a red test rather than a discovered incident.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::sync::Arc;

use fubix_proto::codec::{Decode as _, Encode as _};
use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey};
use fubix_proto::ids::{GrantId, Locator, ROOT_GRANT_ID, RequestNonce};
use fubix_proto::objects::{
    AuthorizationIntent, AuthorizedOperation, ChildContext, ChildSemantic, Discriminator,
    GrantRecord, HeadAuthorization, HeadCiphertexts, ObjectHeader, ObjectKind, SealedObject,
};
use fubix_proto::rights::Rights;
use fubix_proto::suite::Version;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{
    Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
    body_hash, purge_target_set_hash,
};
use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};

/// A fixed, hour-aligned "now" so that coarsening is exact in assertions.
const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);

fn at(offset: Duration) -> Timestamp {
    T0.saturating_add(offset)
}

fn key(byte: u8) -> SigningKey {
    SigningKey::from_seed(&SymmetricKey::new([byte; 32]))
}

fn authority(
    grant: GrantId,
    key: &SigningKey,
    rights: Rights,
    until: Timestamp,
) -> ServerAuthority {
    ServerAuthority {
        grant_id: grant,
        grant_hash: if grant == ROOT_GRANT_ID {
            Digest::default()
        } else {
            Digest::from_bytes([grant.as_bytes()[0]; 32])
        },
        envelope: (grant != ROOT_GRANT_ID).then(|| Locator::from_bytes([grant.as_bytes()[0]; 32])),
        parent_grant_hash: None,
        depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
        public_key: key.verifying_key(),
        delegate_persona: Some(key.verifying_key()),
        rights,
        valid_from: Timestamp::EPOCH,
        valid_until: until,
        quota: if rights.contains(Rights::CONTROLLER) {
            fubix_proto::objects::GrantQuota::CONTROLLER
        } else {
            fubix_proto::objects::GrantQuota::FAIR
        },
        revoked: false,
    }
}

/// A sealed payload of a given shape. The store never decrypts it; the tests use
/// real sealed objects so that the fetch path exercises real decoding.
fn payload(kind: ObjectKind, generation: u64, content: &str) -> Vec<u8> {
    if kind == ObjectKind::Head {
        return head_payload(
            generation,
            body_hash(content.as_bytes()),
            Digest::from_bytes([3; 32]),
        );
    }
    let locator = Locator::from_bytes([0xAB; 32]);
    let header = ObjectHeader::new(
        Version::CURRENT,
        kind,
        0,
        Discriminator::from_generation(generation),
    )
    .with_child_context(ChildContext {
        anchor: locator,
        scope: fubix_proto::ids::DropScope::from_bytes([1; 16]),
        head_manifest: Digest::from_bytes([2; 32]),
        head_generation: generation.max(1),
        grant_id: ROOT_GRANT_ID,
        grant_commitment: Digest::from_bytes([3; 32]),
        semantic: Some(
            ChildSemantic::revision(
                fubix_proto::ids::RevisionId::from_bytes(
                    *Discriminator::from_generation(generation).as_bytes(),
                ),
                &[],
                0,
                0,
            )
            .unwrap(),
        ),
    });
    SealedObject {
        header,
        ciphertext: content.as_bytes().to_vec(),
    }
    .to_canonical()
}

fn head_payload(generation: u64, selection: Digest, grants: Digest) -> Vec<u8> {
    head_payload_with_expiry(generation, selection, grants, None)
}

fn head_payload_with_expiry(
    generation: u64,
    selection: Digest,
    grants: Digest,
    expiry: Option<Timestamp>,
) -> Vec<u8> {
    let cell = |marker: u8| {
        let mut bytes = vec![marker; fubix_proto::crypto::aead::OVERHEAD];
        bytes[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
        bytes
    };
    let digest_cell = |digest: Digest| {
        let mut bytes = vec![0; fubix_proto::crypto::aead::OVERHEAD];
        bytes[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
        bytes[1..33].copy_from_slice(digest.as_bytes());
        bytes
    };
    let cells = HeadCiphertexts {
        selected_heads: vec![selection],
        visibility_tip: None,
        generation: {
            let mut bytes = cell(8);
            bytes[1..9].copy_from_slice(&generation.to_be_bytes());
            bytes
        },
        immutable: cell(1),
        selection: digest_cell(selection),
        visibility: cell(3),
        epoch: cell(4),
        expiry: expiry.map_or_else(
            || cell(5),
            |value| {
                let mut bytes = vec![0; fubix_proto::crypto::aead::OVERHEAD];
                bytes[0] = fubix_proto::crypto::aead::ENVELOPE_VERSION;
                bytes[1..9].copy_from_slice(&value.as_secs().to_be_bytes());
                bytes
            },
        ),
        grants: digest_cell(grants),
        witness: cell(7),
        bindings: (0..8).map(|index| cell(20 + index)).collect(),
    };
    let signer = key(1);
    let effective_expiry = expiry.unwrap_or_else(|| at(Duration::from_days(30)));
    let manifest = cells.sign_manifest(
        fubix_proto::ids::DropScope::from_bytes([0x44; 16]),
        Version::CURRENT,
        fubix_proto::objects::AttributionMode::Audit,
        generation,
        (generation > 1).then_some(Digest::default()),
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
        effective_expiry,
        T0.saturating_add(MAX_LIFETIME),
        None,
        (generation > 1).then_some(fubix_proto::objects::AuthorizationRef {
            locator: Locator::from_bytes([0xA1; 32]),
            commitment: Digest::from_bytes([0xA2; 32]),
        }),
        fubix_proto::wire::canonical_authority_set_hash(&[authority(
            ROOT_GRANT_ID,
            &signer,
            Rights::CONTROLLER,
            T0.saturating_add(MAX_LIFETIME),
        )]),
        ROOT_GRANT_ID,
        &signer,
    );
    let header = ObjectHeader::new(
        Version::CURRENT,
        ObjectKind::Head,
        0,
        Discriminator::from_generation(generation),
    )
    .with_head_manifest(manifest);
    SealedObject {
        header,
        ciphertext: cells.to_canonical(),
    }
    .to_canonical()
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "the fixture accepts generated payload temporaries and returns a replacement encoding"
)]
fn contextualize_head(
    body: Vec<u8>,
    signer: &SigningKey,
    authorizer: GrantId,
    effective_expiry: Timestamp,
    previous: Option<&[u8]>,
    change: fubix_proto::objects::HeadChange,
) -> Vec<u8> {
    let mut sealed = SealedObject::from_canonical(&body).unwrap();
    let cells = HeadCiphertexts::from_canonical(&sealed.ciphertext).unwrap();
    let generation = sealed.header.discriminator.generation().unwrap();
    let predecessor = previous.map(|bytes| {
        SealedObject::from_canonical(bytes)
            .unwrap()
            .header
            .head_manifest
            .unwrap()
            .commitment()
    });
    let authority_commitment = previous.map_or_else(
        || {
            fubix_proto::wire::canonical_authority_set_hash(&[authority(
                ROOT_GRANT_ID,
                signer,
                Rights::CONTROLLER,
                effective_expiry,
            )])
        },
        |bytes| {
            SealedObject::from_canonical(bytes)
                .unwrap()
                .header
                .head_manifest
                .unwrap()
                .authority_commitment
        },
    );
    sealed.header.head_manifest = Some(
        cells.sign_manifest(
            fubix_proto::ids::DropScope::from_bytes([0x44; 16]),
            Version::CURRENT,
            fubix_proto::objects::AttributionMode::Audit,
            generation,
            predecessor,
            change,
            RequestNonce::from_bytes([generation.to_be_bytes()[7]; 16]),
            None,
            sealed.header.key_epoch,
            sealed
                .header
                .head_manifest
                .map_or(0, |manifest| manifest.selection_lineage),
            sealed
                .header
                .head_manifest
                .map_or(0, |manifest| manifest.policy_epoch),
            sealed
                .header
                .head_manifest
                .map_or(0, |manifest| manifest.revocation_epoch),
            effective_expiry,
            T0.saturating_add(MAX_LIFETIME),
            sealed.header.head_manifest.unwrap().transition,
            (generation > 1).then_some(fubix_proto::objects::AuthorizationRef {
                locator: Locator::from_bytes([0xA1; 32]),
                commitment: Digest::from_bytes([0xA2; 32]),
            }),
            authority_commitment,
            authorizer,
            signer,
        ),
    );
    sealed.to_canonical()
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "the fixture accepts generated payload temporaries and returns a replacement encoding"
)]
fn contextualize_child(
    body: Vec<u8>,
    anchor: Locator,
    head: &[u8],
    grant_id: GrantId,
    grant_commitment: Digest,
) -> Vec<u8> {
    let mut child = SealedObject::from_canonical(&body).unwrap();
    let head = SealedObject::from_canonical(head).unwrap();
    let manifest = head.header.head_manifest.unwrap();
    let semantic = (child.header.kind == ObjectKind::Revision).then(|| {
        fubix_proto::objects::ChildSemantic::revision(
            fubix_proto::ids::RevisionId::from_bytes(*child.header.discriminator.as_bytes()),
            &[],
            child.header.key_epoch,
            0,
        )
        .unwrap()
    });
    child.header = child
        .header
        .with_child_context(fubix_proto::objects::ChildContext {
            anchor,
            scope: manifest.scope,
            head_manifest: manifest.commitment(),
            head_generation: manifest.generation,
            grant_id,
            grant_commitment,
            semantic,
        });
    child.to_canonical()
}

#[expect(
    clippy::too_many_arguments,
    reason = "the fixture constructs a complete signed Head transition"
)]
async fn head_transition(
    store: &Store,
    locator: Locator,
    body: Vec<u8>,
    signer: &SigningKey,
    authorizer: GrantId,
    effective_expiry: Timestamp,
    change: fubix_proto::objects::HeadChange,
    now: Timestamp,
) -> Vec<u8> {
    if change == fubix_proto::objects::HeadChange::Expiry {
        return authorized_head_expiry(
            store,
            locator,
            body,
            signer,
            authorizer,
            effective_expiry,
            now,
        )
        .await;
    }
    let previous = store.fetch(locator, now).await.unwrap().unwrap().payload;
    contextualize_head(
        body,
        signer,
        authorizer,
        effective_expiry,
        Some(&previous),
        change,
    )
}

/// Builds and persists the proof-carrying authorization required by a v10 Head
/// expiry CAS, returning the exact successor Head named by that proof.
async fn authorized_head_expiry(
    store: &Store,
    anchor: Locator,
    raw_successor: Vec<u8>,
    signer: &SigningKey,
    authorizer: GrantId,
    effective_expiry: Timestamp,
    now: Timestamp,
) -> Vec<u8> {
    let fetched = store.fetch(anchor, now).await.unwrap().unwrap();
    let predecessor_sealed = SealedObject::from_canonical(&fetched.payload).unwrap();
    let predecessor = predecessor_sealed.header.head_manifest.unwrap();
    let mut successor_sealed = SealedObject::from_canonical(&raw_successor).unwrap();
    let cells = HeadCiphertexts::from_canonical(&successor_sealed.ciphertext).unwrap();
    let generation = successor_sealed.header.discriminator.generation().unwrap();
    let intent = AuthorizationIntent {
        version: predecessor.version,
        scope: predecessor.scope,
        operation: AuthorizedOperation::Expiry,
        predecessor_manifest: predecessor.commitment(),
        predecessor_generation: predecessor.generation,
        successor_generation: generation,
        predecessor_policy: predecessor.authority_commitment,
        successor_policy: predecessor.authority_commitment,
        required_right: Rights::EXPIRY.normalize(),
        authorizer,
        authorizer_key: signer.verifying_key(),
        authorized_at: now,
        previous: predecessor.authorization,
        semantic_transition: None,
        predecessor_key_epoch: predecessor.key_epoch,
        successor_key_epoch: predecessor.key_epoch,
        predecessor_lineage: predecessor.selection_lineage,
        successor_lineage: predecessor.selection_lineage,
        predecessor_policy_epoch: predecessor.policy_epoch,
        successor_policy_epoch: predecessor.policy_epoch,
        predecessor_revocation_epoch: predecessor.revocation_epoch,
        successor_revocation_epoch: predecessor.revocation_epoch,
        nonce: RequestNonce::from_bytes([generation.to_be_bytes()[7].wrapping_add(0xA0); 16]),
    };
    let authorization_ref = fubix_proto::objects::AuthorizationRef {
        locator: Locator::from_bytes(*intent.commitment().as_bytes()),
        commitment: intent.commitment(),
    };
    let successor = cells.sign_manifest(
        predecessor.scope,
        predecessor.version,
        predecessor.attribution,
        generation,
        Some(predecessor.commitment()),
        fubix_proto::objects::HeadChange::Expiry,
        RequestNonce::from_bytes([generation.to_be_bytes()[7]; 16]),
        predecessor.witness_anchor,
        predecessor.key_epoch,
        predecessor.selection_lineage,
        predecessor.policy_epoch,
        predecessor.revocation_epoch,
        effective_expiry,
        predecessor.absolute_max_expiry,
        predecessor.transition,
        Some(authorization_ref),
        predecessor.authority_commitment,
        authorizer,
        signer,
    );
    successor_sealed.header.head_manifest = Some(successor);
    let successor_body = successor_sealed.to_canonical();
    let proof = HeadAuthorization::sign(
        intent,
        predecessor,
        successor,
        fetched.record.authorities.clone(),
        fetched.record.authorities.clone(),
        fubix_proto::objects::PolicyTransitionEvidence::None,
        signer,
    );
    assert!(proof.verify(authorization_ref));
    let authority = fetched
        .record
        .authorities
        .iter()
        .find(|candidate| candidate.grant_id == authorizer)
        .unwrap();
    let proof_sealed = SealedObject {
        header: ObjectHeader::new(
            predecessor.version,
            ObjectKind::HeadAuthorization,
            predecessor.key_epoch,
            Discriminator::from_id(intent.nonce.to_bytes()),
        )
        .with_child_context(ChildContext {
            anchor,
            scope: predecessor.scope,
            head_manifest: predecessor.commitment(),
            head_generation: predecessor.generation,
            grant_id: authorizer,
            grant_commitment: GrantRecord::from_server_authority(authority)
                .attribution_commitment(),
            semantic: None,
        }),
        ciphertext: proof.to_canonical(),
    }
    .to_canonical();
    let proof_outcome = store
        .create(CreateCommand {
            locator: authorization_ref.locator,
            kind: ObjectKind::HeadAuthorization,
            payload: proof_sealed.clone(),
            authorities: Vec::new(),
            request: request_with_authorities_and_anchor(
                signer,
                Operation::Create,
                authorization_ref.locator,
                predecessor.generation,
                generation.to_be_bytes()[7].wrapping_add(0xB0),
                predecessor.effective_expiry,
                authorizer,
                &proof_sealed,
                Some(&[]),
                Some(anchor),
            ),
            now,
            control_anchor: Some(anchor),
        })
        .await
        .unwrap();
    assert!(
        proof_outcome.is_accepted(),
        "authorization fixture rejected: {proof_outcome:?}"
    );
    successor_body
}

#[expect(
    clippy::too_many_arguments,
    reason = "the fixture binds every current-Head authorization input"
)]
async fn request_for_current_head(
    store: &Store,
    key: &SigningKey,
    operation: Operation,
    locator: Locator,
    generation: u64,
    nonce: u8,
    expiry: Timestamp,
    grant: GrantId,
    body: &[u8],
    now: Timestamp,
) -> SignedRequest {
    let current = store.fetch(locator, now).await.unwrap().unwrap().payload;
    let sealed = SealedObject::from_canonical(&current).unwrap();
    RequestContext {
        protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
        operation,
        locator,
        expected_generation: generation,
        request_nonce: RequestNonce::from_bytes([nonce; 16]),
        body_hash: body_hash(body),
        authority_set_hash: fubix_proto::wire::authority_set_hash(None),
        requested_expiry: expiry,
        grant_id: grant,
        key_epoch: 0,
        control_anchor: None,
        expected_manifest: Some(sealed.header.head_manifest.unwrap().commitment()),
        object_kind: ObjectKind::Head,
    }
    .sign(key)
}

#[expect(
    clippy::too_many_arguments,
    reason = "a request context has nine authenticated fields"
)]
fn request(
    key: &SigningKey,
    operation: Operation,
    locator: Locator,
    generation: u64,
    nonce: u8,
    expiry: Timestamp,
    grant: GrantId,
    body: &[u8],
) -> SignedRequest {
    request_with_authorities(
        key, operation, locator, generation, nonce, expiry, grant, body, None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "a request context has authenticated fields"
)]
fn request_with_authorities(
    key: &SigningKey,
    operation: Operation,
    locator: Locator,
    generation: u64,
    nonce: u8,
    expiry: Timestamp,
    grant: GrantId,
    body: &[u8],
    authorities: Option<&[ServerAuthority]>,
) -> SignedRequest {
    request_with_authorities_and_anchor(
        key,
        operation,
        locator,
        generation,
        nonce,
        expiry,
        grant,
        body,
        authorities,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "a request context has authenticated fields"
)]
fn request_with_authorities_and_anchor(
    key: &SigningKey,
    operation: Operation,
    locator: Locator,
    generation: u64,
    nonce: u8,
    expiry: Timestamp,
    grant: GrantId,
    body: &[u8],
    authorities: Option<&[ServerAuthority]>,
    control_anchor: Option<Locator>,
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
        control_anchor,
        expected_manifest,
        object_kind,
    }
    .sign(key)
}

fn store(directory: &tempfile::TempDir, shards: usize, durable: bool) -> Store {
    let mut config = StoreConfig::new(directory.path());
    config.shards = shards;
    config.durable = durable;
    config.max_batch = 64;
    Store::open(&config).unwrap()
}

fn manifest(targets: &[Locator]) -> PurgeManifest {
    let target_set_hash = purge_target_set_hash(targets);
    let mut operation_id = [0u8; 16];
    operation_id.copy_from_slice(&target_set_hash.as_bytes()[..16]);
    PurgeManifest {
        operation_id: RequestNonce::from_bytes(operation_id),
        target_set_hash,
        total_targets: u32::try_from(targets.len()).unwrap(),
        batch_count: u32::from(!targets.is_empty()),
    }
}

async fn create_head(
    store: &Store,
    locator: Locator,
    owner: &SigningKey,
    expiry: Timestamp,
    now: Timestamp,
    nonce: u8,
) -> Outcome {
    store
        .create(head_command(locator, owner, expiry, now, nonce))
        .await
        .unwrap()
}

fn head_command(
    locator: Locator,
    owner: &SigningKey,
    expiry: Timestamp,
    now: Timestamp,
    nonce: u8,
) -> CreateCommand {
    let authorities = vec![authority(
        ROOT_GRANT_ID,
        owner,
        Rights::CONTROLLER,
        now.coarse().saturating_add(MAX_LIFETIME),
    )];
    let mut sealed =
        SealedObject::from_canonical(&payload(ObjectKind::Head, 1, "initial")).unwrap();
    let cells = HeadCiphertexts::from_canonical(&sealed.ciphertext).unwrap();
    sealed.header.head_manifest = Some(cells.sign_manifest(
        fubix_proto::ids::DropScope::from_bytes([0x44; 16]),
        Version::CURRENT,
        fubix_proto::objects::AttributionMode::Audit,
        1,
        None,
        fubix_proto::objects::HeadChange::Genesis,
        RequestNonce::from_bytes([1; 16]),
        None,
        0,
        0,
        0,
        0,
        expiry,
        now.coarse().saturating_add(MAX_LIFETIME),
        None,
        None,
        fubix_proto::wire::canonical_authority_set_hash(&authorities),
        ROOT_GRANT_ID,
        owner,
    ));
    let body = sealed.to_canonical();
    CreateCommand {
        locator,
        kind: ObjectKind::Head,
        payload: body.clone(),
        // The root grant is written to last as long as the Drop possibly
        // can; the Drop's own expiry is what actually bounds it.
        authorities: authorities.clone(),
        request: request_with_authorities(
            owner,
            Operation::Create,
            locator,
            0,
            nonce,
            expiry,
            ROOT_GRANT_ID,
            &body,
            Some(&authorities),
        ),
        now,
        control_anchor: None,
    }
}

#[tokio::test]
async fn create_then_fetch_round_trips() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 2, false);
    let owner = key(1);
    let locator = Locator::from_bytes([7; 32]);
    let expiry = at(Duration::from_days(30));

    let outcome = create_head(&store, locator, &owner, expiry, T0, 1).await;
    assert!(matches!(outcome, Outcome::Accepted { generation: 1, .. }));

    let fetched = store
        .fetch(locator, T0)
        .await
        .unwrap()
        .expect("object is present");
    assert_eq!(fetched.record.generation, 1);
    assert_eq!(fetched.record.created_at, T0);
    assert_eq!(fetched.record.expiry, expiry);
    assert_eq!(
        fetched.record.absolute_max_expiry,
        T0.saturating_add(MAX_LIFETIME)
    );

    let wire = fetched.into_wire().unwrap();
    assert_eq!(wire.kind, ObjectKind::Head);
    assert_eq!(wire.authorities.len(), 1);
}

#[tokio::test]
async fn clear_object_metadata_cannot_disagree_with_the_sealed_header() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([0x44; 32]);
    let expiry = at(Duration::from_days(30));
    let sealed_as_head = payload(ObjectKind::Head, 1, "header says head");
    let authorities = vec![authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry)];

    let outcome = store
        .create(CreateCommand {
            locator,
            kind: ObjectKind::Revision,
            payload: sealed_as_head.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &owner,
                Operation::Create,
                locator,
                0,
                0x44,
                expiry,
                ROOT_GRANT_ID,
                &sealed_as_head,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);
    assert!(store.fetch(locator, T0).await.unwrap().is_none());
}

/// `A-14`, `R-LIFE-01`: update at day 179 with a maximal request; the boundary
/// must not move. This is the exact failure §6.2.2 measured — a sliding cap that
/// yields an effective lifetime of 359 days.
#[tokio::test]
async fn repeated_edits_never_extend_the_absolute_maximum() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([9; 32]);

    let boundary = T0.saturating_add(MAX_LIFETIME);
    create_head(&store, locator, &owner, boundary, T0, 1).await;

    let mut generation = 1;
    let selection = body_hash(b"initial");
    for (nonce, day) in (10u8..).zip([1u64, 90, 179]) {
        let now = at(Duration::from_days(day));
        // Expiry-only transitions must actually shorten the lease. Keep each
        // shortening tiny so the final write still happens immediately before
        // the immutable absolute boundary.
        let requested_expiry =
            Timestamp::from_secs(boundary.as_secs().saturating_sub(u64::from(nonce - 9)));
        let raw = head_payload_with_expiry(
            generation + 1,
            selection,
            Digest::from_bytes([3; 32]),
            Some(requested_expiry),
        );
        let body = head_transition(
            &store,
            locator,
            raw,
            &owner,
            ROOT_GRANT_ID,
            requested_expiry,
            fubix_proto::objects::HeadChange::Expiry,
            now,
        )
        .await;
        let outcome = store
            .compare_and_swap(CasCommand {
                locator,
                payload: body.clone(),
                authorities: None,
                request: request(
                    &owner,
                    Operation::HeadExpiry,
                    locator,
                    generation,
                    nonce,
                    requested_expiry,
                    ROOT_GRANT_ID,
                    &body,
                ),
                now,
            })
            .await
            .unwrap();
        let Outcome::Accepted {
            generation: next,
            expiry,
            absolute_max_expiry,
        } = outcome
        else {
            panic!("edit at day {day} was rejected: {outcome:?}");
        };
        assert_eq!(
            expiry, requested_expiry,
            "granted expiry did not match the bounded request at day {day}"
        );
        assert_eq!(
            absolute_max_expiry, boundary,
            "the boundary itself moved at day {day}"
        );
        generation = next;
    }

    // And past the boundary the object is simply gone.
    assert!(store.fetch(locator, boundary).await.unwrap().is_none());
}

/// `R-LIFE-02`: an expired record is not mutable, and cannot be resurrected.
#[tokio::test]
async fn an_expired_object_cannot_be_mutated_or_recreated() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([11; 32]);
    let expiry = at(Duration::from_days(1));

    create_head(&store, locator, &owner, expiry, T0, 1).await;
    let after = expiry.saturating_add(Duration::from_secs(1));

    // Reads see nothing.
    assert!(store.fetch(locator, after).await.unwrap().is_none());

    // Writes are refused, with the uniform answer.
    let body = payload(ObjectKind::Head, 2, "resurrect");
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: body.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                locator,
                1,
                2,
                after.saturating_add(Duration::from_days(1)),
                ROOT_GRANT_ID,
                &body,
            ),
            now: after,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);

    // And creating over it is refused too, both before and after collection.
    let recreate = create_head(
        &store,
        locator,
        &owner,
        after.saturating_add(Duration::from_days(1)),
        after,
        3,
    )
    .await;
    assert_eq!(recreate, Outcome::Unavailable);

    store.collect(after, 1024).await.unwrap();
    let recreate = create_head(
        &store,
        locator,
        &owner,
        after.saturating_add(Duration::from_days(1)),
        after,
        4,
    )
    .await;
    assert_eq!(recreate, Outcome::Unavailable);
}

/// `R-LIFE-03`: the tombstone blocks the locator until the *original* boundary,
/// and releases it afterwards.
#[tokio::test]
async fn a_tombstone_blocks_locator_reuse_until_the_original_boundary() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([13; 32]);
    let boundary = T0.saturating_add(MAX_LIFETIME);

    create_head(&store, locator, &owner, at(Duration::from_days(1)), T0, 1).await;

    // Delete it outright on day zero.
    let manifest = manifest(&[]);
    let command = PurgeCommand {
        compaction: None,
        locator,
        targets: Vec::new(),
        request: request_for_current_head(
            &store,
            &owner,
            Operation::Delete,
            locator,
            1,
            2,
            Timestamp::EPOCH,
            ROOT_GRANT_ID,
            &fubix_proto::wire::purge_body(&manifest, 0, true, &[]),
            T0,
        )
        .await,
        now: T0,
        manifest,
        batch_index: 0,
        finalize: true,
    };
    let deleted = store.purge(command.clone()).await.unwrap();
    assert!(deleted.is_accepted());
    assert!(store.fetch(locator, T0).await.unwrap().is_none());

    // The exact signed begin command remains reconcilable after the generic
    // 24-hour nonce cache has expired, through the immutable Drop boundary.
    let mut late_replay = command;
    late_replay.now = T0.saturating_add(Duration::from_days(2));
    let replayed = store.purge(late_replay).await.unwrap();
    assert_eq!(replayed, deleted);

    // One second before the original boundary, the locator is still guarded.
    let just_before = Timestamp::from_secs(boundary.as_secs() - 1);
    let blocked = create_head(
        &store,
        locator,
        &owner,
        just_before.saturating_add(Duration::from_secs(60)),
        just_before,
        3,
    )
    .await;
    assert_eq!(blocked, Outcome::Unavailable);

    // After the boundary lapses and the tombstone is collected, it is free.
    store.collect(boundary, 1024).await.unwrap();
    let reused = create_head(
        &store,
        locator,
        &owner,
        boundary.saturating_add(Duration::from_days(1)),
        boundary,
        4,
    )
    .await;
    assert!(
        reused.is_accepted(),
        "a lapsed tombstone must release its locator"
    );
}

/// `A-24`, §6.2.5: two editors racing from the same generation. Exactly one wins;
/// the loser is told, and nothing is silently lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_editors_never_silently_lose_a_write() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(store(&directory, 4, false));
    let owner = key(1);
    let locator = Locator::from_bytes([17; 32]);
    let expiry = at(Duration::from_days(30));
    create_head(&store, locator, &owner, expiry, T0, 1).await;
    let next_expiry = at(Duration::from_days(29));
    let successor = authorized_head_expiry(
        &store,
        locator,
        head_payload_with_expiry(
            2,
            body_hash(b"initial"),
            Digest::from_bytes([3; 32]),
            Some(next_expiry),
        ),
        &owner,
        ROOT_GRANT_ID,
        next_expiry,
        T0,
    )
    .await;

    // Sixteen editors all believe generation 1 is current.
    let mut handles = Vec::new();
    for index in 0..16u8 {
        let store = Arc::clone(&store);
        let owner = key(1);
        let body = successor.clone();
        handles.push(tokio::spawn(async move {
            store
                .compare_and_swap(CasCommand {
                    locator,
                    payload: body.clone(),
                    authorities: None,
                    request: request(
                        &owner,
                        Operation::HeadExpiry,
                        locator,
                        1,
                        index + 20,
                        next_expiry,
                        ROOT_GRANT_ID,
                        &body,
                    ),
                    now: T0,
                })
                .await
                .unwrap()
        }));
    }

    let mut accepted = 0;
    let mut conflicts = 0;
    for handle in handles {
        match handle.await.unwrap() {
            Outcome::Accepted { generation, .. } => {
                assert_eq!(generation, 2);
                accepted += 1;
            }
            Outcome::Rejected(RejectionCode::Conflict) => conflicts += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(accepted, 1, "exactly one writer may win a compare-and-swap");
    assert_eq!(
        conflicts, 15,
        "every loser must be told, not silently dropped"
    );
    assert_eq!(
        store
            .fetch(locator, T0)
            .await
            .unwrap()
            .unwrap()
            .record
            .generation,
        2
    );
}

/// `R-ERROR-01`, §16.3: missing, expired, deleted, and unauthorized must be one
/// externally indistinguishable answer.
#[tokio::test]
async fn every_denial_is_the_same_answer() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 2, false);
    let owner = key(1);
    let intruder = key(200);
    let expiry = at(Duration::from_days(1));

    // (a) a locator that never existed
    let missing = Locator::from_bytes([31; 32]);
    let body = payload(ObjectKind::Head, 2, "x");
    let a = store
        .compare_and_swap(CasCommand {
            locator: missing,
            payload: body.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                missing,
                1,
                40,
                expiry,
                ROOT_GRANT_ID,
                &body,
            ),
            now: T0,
        })
        .await
        .unwrap();

    // (b) an object that expired
    let expired = Locator::from_bytes([32; 32]);
    create_head(&store, expired, &owner, expiry, T0, 41).await;
    let after = expiry.saturating_add(Duration::from_secs(1));
    let b = store
        .compare_and_swap(CasCommand {
            locator: expired,
            payload: body.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                expired,
                1,
                42,
                after.saturating_add(Duration::from_days(1)),
                ROOT_GRANT_ID,
                &body,
            ),
            now: after,
        })
        .await
        .unwrap();

    // (c) an object that was deleted
    let deleted = Locator::from_bytes([33; 32]);
    create_head(&store, deleted, &owner, expiry, T0, 43).await;
    let manifest = manifest(&[]);
    store
        .purge(PurgeCommand {
            compaction: None,
            locator: deleted,
            targets: Vec::new(),
            request: request_for_current_head(
                &store,
                &owner,
                Operation::Delete,
                deleted,
                1,
                44,
                Timestamp::EPOCH,
                ROOT_GRANT_ID,
                &fubix_proto::wire::purge_body(&manifest, 0, true, &[]),
                T0,
            )
            .await,
            now: T0,
            manifest,
            batch_index: 0,
            finalize: true,
        })
        .await
        .unwrap();
    let c = store
        .compare_and_swap(CasCommand {
            locator: deleted,
            payload: body.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                deleted,
                1,
                45,
                expiry,
                ROOT_GRANT_ID,
                &body,
            ),
            now: T0,
        })
        .await
        .unwrap();

    // (d) a live object the caller is not authorized for
    let live = Locator::from_bytes([34; 32]);
    create_head(&store, live, &owner, expiry, T0, 46).await;
    let d = store
        .compare_and_swap(CasCommand {
            locator: live,
            payload: body.clone(),
            authorities: None,
            request: request(
                &intruder,
                Operation::HeadEdit,
                live,
                1,
                47,
                expiry,
                ROOT_GRANT_ID,
                &body,
            ),
            now: T0,
        })
        .await
        .unwrap();

    assert_eq!(a, Outcome::Unavailable);
    assert_eq!(b, Outcome::Unavailable);
    assert_eq!(c, Outcome::Unavailable);
    assert_eq!(d, Outcome::Unavailable);

    // And identical on the wire, byte for byte.
    let encodings: Vec<Vec<u8>> = [a, b, c, d]
        .into_iter()
        .map(|outcome| fubix_proto::wire::ResponseKind::from(outcome).to_canonical())
        .collect();
    assert!(encodings.windows(2).all(|pair| pair[0] == pair[1]));

    // The live object is untouched: the unauthorized attempt changed nothing.
    assert_eq!(
        store
            .fetch(live, T0)
            .await
            .unwrap()
            .unwrap()
            .record
            .generation,
        1
    );
}

/// §16.4: a retried request replays its recorded outcome rather than re-applying.
#[tokio::test]
async fn a_replayed_request_is_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([51; 32]);
    let expiry = at(Duration::from_days(30));
    create_head(&store, locator, &owner, expiry, T0, 1).await;

    let body = head_transition(
        &store,
        locator,
        payload(ObjectKind::Head, 2, "once"),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        fubix_proto::objects::HeadChange::Selection,
        T0,
    )
    .await;
    let command = CasCommand {
        locator,
        payload: body.clone(),
        authorities: None,
        request: request(
            &owner,
            Operation::HeadEdit,
            locator,
            1,
            60,
            expiry,
            ROOT_GRANT_ID,
            &body,
        ),
        now: T0,
    };

    let first = store.compare_and_swap(command.clone()).await.unwrap();
    let second = store.compare_and_swap(command.clone()).await.unwrap();
    let third = store.compare_and_swap(command).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(second, third);
    assert_eq!(first, Outcome::Rejected(RejectionCode::NotApplicable));
    // A missing durable transition permit is rejected identically on replay.
    assert_eq!(
        store
            .fetch(locator, T0)
            .await
            .unwrap()
            .unwrap()
            .record
            .generation,
        1
    );

    // A recreate replay is likewise stable.
    let created = create_head(&store, locator, &owner, expiry, T0, 1).await;
    assert!(matches!(created, Outcome::Accepted { generation: 1, .. }));
}

/// A nonce can replay only the exact command that claimed it. Same-shard tuple
/// changes fail uniformly; another shard performs fresh authorization and never
/// receives a cached outcome from the first tenant.
#[tokio::test]
async fn nonce_reuse_cannot_cross_objects_shards_or_tenants() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 4, false);
    let alice = key(1);
    let bob = key(2);
    let expiry = at(Duration::from_days(30));
    let nonce = 61;

    let alice_head = Locator::from_bytes([0; 32]); // shard 0
    assert!(
        create_head(&store, alice_head, &alice, expiry, T0, nonce)
            .await
            .is_accepted()
    );

    let same_shard_bob = {
        let mut bytes = [0u8; 32];
        bytes[1] = 4; // u16 prefix 4, still shard 0
        Locator::from_bytes(bytes)
    };
    assert_eq!(
        create_head(&store, same_shard_bob, &bob, expiry, T0, nonce).await,
        Outcome::Unavailable
    );
    assert!(store.fetch(same_shard_bob, T0).await.unwrap().is_none());

    let other_shard_bob = {
        let mut bytes = [0u8; 32];
        bytes[1] = 1; // shard 1
        Locator::from_bytes(bytes)
    };
    assert!(
        create_head(&store, other_shard_bob, &bob, expiry, T0, nonce)
            .await
            .is_accepted()
    );

    let unauthorized = {
        let mut bytes = [0u8; 32];
        bytes[1] = 2; // shard 2, no prior claim
        Locator::from_bytes(bytes)
    };
    let body = contextualize_head(
        payload(ObjectKind::Head, 1, "bob's head"),
        &bob,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let authorities = vec![authority(ROOT_GRANT_ID, &bob, Rights::CONTROLLER, expiry)];
    let outcome = store
        .create(CreateCommand {
            locator: unauthorized,
            kind: ObjectKind::Head,
            payload: body.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &alice,
                Operation::Create,
                unauthorized,
                0,
                nonce,
                expiry,
                ROOT_GRANT_ID,
                &body,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);
    assert!(store.fetch(unauthorized, T0).await.unwrap().is_none());
}

#[tokio::test]
async fn accepted_purge_nonce_cannot_be_replayed_as_another_tenants_delete() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 4, false);
    let alice = key(1);
    let bob = key(2);
    let expiry = at(Duration::from_days(30));
    let alice_head = Locator::from_bytes([0; 32]);
    let mut bob_bytes = [0u8; 32];
    bob_bytes[1] = 4; // same shard as Alice
    let bob_head = Locator::from_bytes(bob_bytes);
    create_head(&store, alice_head, &alice, expiry, T0, 1).await;
    create_head(&store, bob_head, &bob, expiry, T0, 2).await;

    let empty = manifest(&[]);
    let nonce = 77;
    let also_rejected = store
        .purge(PurgeCommand {
            compaction: None,
            locator: alice_head,
            targets: vec![],
            request: request_for_current_head(
                &store,
                &alice,
                Operation::Purge,
                alice_head,
                1,
                nonce,
                Timestamp::EPOCH,
                ROOT_GRANT_ID,
                &fubix_proto::wire::purge_body(&empty, 0, true, &[]),
                T0,
            )
            .await,
            now: T0,
            manifest: empty,
            batch_index: 0,
            finalize: true,
        })
        .await
        .unwrap();
    assert_eq!(also_rejected, Outcome::Unavailable);

    let mut forged_manifest = empty;
    forged_manifest.operation_id = RequestNonce::from_bytes([0xD0; 16]);
    let forged = store
        .purge(PurgeCommand {
            compaction: None,
            locator: bob_head,
            targets: vec![],
            request: request_for_current_head(
                &store,
                &alice,
                Operation::Delete,
                bob_head,
                1,
                nonce,
                Timestamp::EPOCH,
                ROOT_GRANT_ID,
                &fubix_proto::wire::purge_body(&forged_manifest, 0, true, &[]),
                T0,
            )
            .await,
            now: T0,
            manifest: forged_manifest,
            batch_index: 0,
            finalize: true,
        })
        .await
        .unwrap();
    assert_eq!(forged, Outcome::Unavailable);
    assert!(store.fetch(bob_head, T0).await.unwrap().is_some());
}

/// v10 genesis accepts only the root authority; delegates arrive as envelopes.
#[tokio::test]
async fn genesis_rejects_preseeded_editor_and_reader_authorities() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let editor = key(2);
    let reader = key(3);
    let editor_grant = GrantId::from_bytes([2; 16]);
    let reader_grant = GrantId::from_bytes([3; 16]);
    let locator = Locator::from_bytes([61; 32]);
    let expiry = at(Duration::from_days(30));

    let body = contextualize_head(
        payload(ObjectKind::Head, 1, "initial"),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let authorities = vec![
        authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry),
        authority(editor_grant, &editor, Rights::EDITOR, expiry),
        authority(reader_grant, &reader, Rights::READER, expiry),
    ];
    let seeded = store
        .create(CreateCommand {
            locator,
            kind: ObjectKind::Head,
            payload: body.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &owner,
                Operation::Create,
                locator,
                0,
                70,
                expiry,
                ROOT_GRANT_ID,
                &body,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(seeded, Outcome::Unavailable);
    if seeded == Outcome::Unavailable {
        // The legacy post-seeding scenario below is unreachable in v10.
        return;
    }

    let edit = |signer: SigningKey, grant: GrantId, generation: u64, nonce: u8| {
        let body = contextualize_head(
            payload(ObjectKind::Head, generation + 1, "edited"),
            &signer,
            grant,
            expiry,
            Some(&body),
            fubix_proto::objects::HeadChange::Selection,
        );
        CasCommand {
            locator,
            payload: body.clone(),
            authorities: None,
            request: request(
                &signer,
                Operation::HeadEdit,
                locator,
                generation,
                nonce,
                expiry,
                grant,
                &body,
            ),
            now: T0,
        }
    };

    // A reader cannot edit — and is told nothing more than "unavailable".
    assert_eq!(
        store
            .compare_and_swap(edit(key(3), reader_grant, 1, 71))
            .await
            .unwrap(),
        Outcome::Unavailable
    );
    // An editor can.
    assert!(
        store
            .compare_and_swap(edit(key(2), editor_grant, 1, 72))
            .await
            .unwrap()
            .is_accepted()
    );

    // But an editor cannot rewrite the authority set to promote itself.
    let body = head_transition(
        &store,
        locator,
        payload(ObjectKind::Head, 3, "promote"),
        &editor,
        editor_grant,
        expiry,
        fubix_proto::objects::HeadChange::Selection,
        T0,
    )
    .await;
    let promoted = vec![authority(editor_grant, &editor, Rights::CONTROLLER, expiry)];
    let promotion = store
        .compare_and_swap(CasCommand {
            locator,
            payload: body.clone(),
            authorities: Some(promoted.clone()),
            request: request_with_authorities(
                &editor,
                Operation::HeadEdit,
                locator,
                2,
                73,
                expiry,
                editor_grant,
                &body,
                Some(&promoted),
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(promotion, Outcome::Rejected(RejectionCode::NotApplicable));

    // A reader cannot delete.
    let manifest = manifest(&[]);
    let deletion = store
        .purge(PurgeCommand {
            compaction: None,
            locator,
            targets: Vec::new(),
            request: request_for_current_head(
                &store,
                &reader,
                Operation::Delete,
                locator,
                2,
                74,
                Timestamp::EPOCH,
                reader_grant,
                &fubix_proto::wire::purge_body(&manifest, 0, true, &[]),
                T0,
            )
            .await,
            now: T0,
            manifest,
            batch_index: 0,
            finalize: true,
        })
        .await
        .unwrap();
    assert_eq!(deletion, Outcome::Unavailable);
    assert!(store.fetch(locator, T0).await.unwrap().is_some());
}

#[tokio::test]
async fn genesis_rejects_a_preseeded_delegator_authority() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let delegator_key = key(4);
    let child_key = key(5);
    let delegator_id = GrantId::from_bytes([4; 16]);
    let child_id = GrantId::from_bytes([5; 16]);
    let locator = Locator::from_bytes([0x62; 32]);
    let expiry = at(Duration::from_days(30));
    let selection = body_hash(b"selection");

    let root = authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry);
    let delegator = authority(
        delegator_id,
        &delegator_key,
        Rights::READ | Rights::DELEGATE,
        expiry,
    );
    let authorities = vec![root, delegator];
    let initial = contextualize_head(
        head_payload(1, selection, Digest::from_bytes([1; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let seeded = store
        .create(CreateCommand {
            locator,
            kind: ObjectKind::Head,
            payload: initial.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &owner,
                Operation::Create,
                locator,
                0,
                87,
                expiry,
                ROOT_GRANT_ID,
                &initial,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(seeded, Outcome::Unavailable);
    if seeded == Outcome::Unavailable {
        // The legacy post-seeding scenario below is unreachable in v10.
        return;
    }

    let mut amplified = authority(child_id, &child_key, Rights::CONTROLLER, expiry);
    amplified.parent_grant_hash = Some(delegator.grant_hash);
    amplified.depth = delegator.depth - 1;
    let mut replacement = authorities.clone();
    replacement.push(amplified);
    let next = contextualize_head(
        head_payload(2, selection, Digest::from_bytes([2; 32])),
        &delegator_key,
        delegator_id,
        expiry,
        Some(&initial),
        fubix_proto::objects::HeadChange::Grants,
    );
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: next.clone(),
            authorities: Some(replacement.clone()),
            request: request_with_authorities(
                &delegator_key,
                Operation::HeadDelegate,
                locator,
                1,
                88,
                expiry,
                delegator_id,
                &next,
                Some(&replacement),
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Rejected(RejectionCode::NotApplicable));

    let mut attenuated = amplified;
    attenuated.rights = Rights::READER;
    let mut replacement = authorities;
    replacement.push(attenuated);
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: next.clone(),
            authorities: Some(replacement.clone()),
            request: request_with_authorities(
                &delegator_key,
                Operation::HeadDelegate,
                locator,
                1,
                89,
                expiry,
                delegator_id,
                &next,
                Some(&replacement),
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert!(outcome.is_accepted());
}

#[tokio::test]
async fn genesis_rejects_a_preseeded_nested_authority_subtree() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let parent_key = key(6);
    let child_key = key(7);
    let parent_id = GrantId::from_bytes([6; 16]);
    let child_id = GrantId::from_bytes([7; 16]);
    let locator = Locator::from_bytes([0x63; 32]);
    let expiry = at(Duration::from_days(30));
    let selection = body_hash(b"selection");

    let root = authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry);
    let parent = authority(parent_id, &parent_key, Rights::CONTROLLER, expiry);
    let mut child = authority(child_id, &child_key, Rights::EDITOR, expiry);
    child.parent_grant_hash = Some(parent.grant_hash);
    child.depth = parent.depth - 1;
    let authorities = vec![root, parent, child];
    let initial = contextualize_head(
        head_payload(1, selection, Digest::from_bytes([1; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let seeded = store
        .create(CreateCommand {
            locator,
            kind: ObjectKind::Head,
            payload: initial.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &owner,
                Operation::Create,
                locator,
                0,
                90,
                expiry,
                ROOT_GRANT_ID,
                &initial,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(seeded, Outcome::Unavailable);
    if seeded == Outcome::Unavailable {
        // The legacy post-seeding scenario below is unreachable in v10.
        return;
    }

    let mut revoked = authorities;
    revoked[1].revoked = true;
    let revocation = contextualize_head(
        head_payload(2, selection, Digest::from_bytes([2; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        Some(&initial),
        fubix_proto::objects::HeadChange::Grants,
    );
    assert!(
        store
            .compare_and_swap(CasCommand {
                locator,
                payload: revocation.clone(),
                authorities: Some(revoked.clone()),
                request: request_with_authorities(
                    &owner,
                    Operation::HeadRevoke,
                    locator,
                    1,
                    91,
                    expiry,
                    ROOT_GRANT_ID,
                    &revocation,
                    Some(&revoked),
                ),
                now: T0,
            })
            .await
            .unwrap()
            .is_accepted()
    );

    let edit = contextualize_head(
        head_payload(3, body_hash(b"child edit"), Digest::from_bytes([2; 32])),
        &child_key,
        child_id,
        expiry,
        Some(&revocation),
        fubix_proto::objects::HeadChange::Selection,
    );
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: edit.clone(),
            authorities: None,
            request: request(
                &child_key,
                Operation::HeadEdit,
                locator,
                2,
                92,
                expiry,
                child_id,
                &edit,
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);
}

#[tokio::test]
async fn a_signed_operation_label_cannot_modify_another_head_cell() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([79; 32]);
    let expiry = at(Duration::from_days(30));
    let original_selection = body_hash(b"original");
    let changed_selection = body_hash(b"changed");
    let grants = Digest::from_bytes([3; 32]);

    let initial = contextualize_head(
        head_payload(1, original_selection, grants),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let authorities = vec![authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry)];
    assert!(
        store
            .create(CreateCommand {
                locator,
                kind: ObjectKind::Head,
                payload: initial.clone(),
                authorities: authorities.clone(),
                request: request_with_authorities(
                    &owner,
                    Operation::Create,
                    locator,
                    0,
                    80,
                    expiry,
                    ROOT_GRANT_ID,
                    &initial,
                    Some(&authorities),
                ),
                now: T0,
                control_anchor: None,
            })
            .await
            .unwrap()
            .is_accepted()
    );

    let forged = contextualize_head(
        head_payload(2, changed_selection, grants),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        Some(&initial),
        fubix_proto::objects::HeadChange::Selection,
    );
    let rejected = store
        .compare_and_swap(CasCommand {
            locator,
            payload: forged.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadExpiry,
                locator,
                1,
                81,
                expiry,
                ROOT_GRANT_ID,
                &forged,
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(rejected, Outcome::Rejected(RejectionCode::NotApplicable));

    let accepted = store
        .compare_and_swap(CasCommand {
            locator,
            payload: forged.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                locator,
                1,
                82,
                expiry,
                ROOT_GRANT_ID,
                &forged,
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(accepted, Outcome::Rejected(RejectionCode::NotApplicable));
}

#[tokio::test]
async fn an_edit_cannot_replace_a_second_encrypted_head_cell() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([0x7A; 32]);
    let expiry = at(Duration::from_days(30));
    let initial = contextualize_head(
        head_payload(1, body_hash(b"original"), Digest::from_bytes([3; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let authorities = vec![authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry)];
    assert!(
        store
            .create(CreateCommand {
                locator,
                kind: ObjectKind::Head,
                payload: initial.clone(),
                authorities: authorities.clone(),
                request: request_with_authorities(
                    &owner,
                    Operation::Create,
                    locator,
                    0,
                    85,
                    expiry,
                    ROOT_GRANT_ID,
                    &initial,
                    Some(&authorities),
                ),
                now: T0,
                control_anchor: None,
            })
            .await
            .unwrap()
            .is_accepted()
    );

    // Build a structurally valid generation-two edit, then also replace the
    // visibility ciphertext and honestly recompute the public manifest. A
    // commitment-only design would accept this client-supplied description;
    // comparing the actual old/new ciphertext cells must reject it.
    let legitimate = contextualize_head(
        head_payload(2, body_hash(b"edited"), Digest::from_bytes([3; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        Some(&initial),
        fubix_proto::objects::HeadChange::Selection,
    );
    let mut sealed = SealedObject::from_canonical(&legitimate).unwrap();
    let mut cells = HeadCiphertexts::from_canonical(&sealed.ciphertext).unwrap();
    *cells.visibility.last_mut().unwrap() ^= 1;
    sealed.ciphertext = cells.to_canonical();
    let forged = sealed.to_canonical();

    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: forged.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                locator,
                1,
                86,
                expiry,
                ROOT_GRANT_ID,
                &forged,
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Rejected(RejectionCode::Malformed));
}

#[tokio::test]
async fn replacement_authorities_cannot_be_substituted_after_signing() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let delegate_a = key(2);
    let delegate_b = key(3);
    let locator = Locator::from_bytes([80; 32]);
    let expiry = at(Duration::from_days(30));
    let selection = body_hash(b"same");
    let initial = contextualize_head(
        head_payload(1, selection, Digest::from_bytes([3; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let authorities = vec![authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry)];
    assert!(
        store
            .create(CreateCommand {
                locator,
                kind: ObjectKind::Head,
                payload: initial.clone(),
                authorities: authorities.clone(),
                request: request_with_authorities(
                    &owner,
                    Operation::Create,
                    locator,
                    0,
                    83,
                    expiry,
                    ROOT_GRANT_ID,
                    &initial,
                    Some(&authorities),
                ),
                now: T0,
                control_anchor: None,
            })
            .await
            .unwrap()
            .is_accepted()
    );

    let payload = head_payload(2, selection, Digest::from_bytes([4; 32]));
    let mut signed_set = authorities.clone();
    signed_set.push(authority(
        GrantId::from_bytes([4; 16]),
        &delegate_a,
        Rights::EDITOR,
        expiry,
    ));
    let mut substituted = authorities;
    substituted.push(authority(
        GrantId::from_bytes([5; 16]),
        &delegate_b,
        Rights::CONTROLLER,
        expiry,
    ));
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: payload.clone(),
            authorities: Some(substituted),
            request: request_with_authorities(
                &owner,
                Operation::HeadDelegate,
                locator,
                1,
                84,
                expiry,
                ROOT_GRANT_ID,
                &payload,
                Some(&signed_set),
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Rejected(RejectionCode::Malformed));
}

/// §6.2.4: an immutable object cannot self-register or be replaced.
#[tokio::test]
async fn immutable_objects_cannot_be_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([81; 32]);
    let expiry = at(Duration::from_days(30));

    let body = payload(ObjectKind::Revision, 1, "revision one");
    let authorities = vec![authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry)];
    let create = store
        .create(CreateCommand {
            locator,
            kind: ObjectKind::Revision,
            payload: body.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &owner,
                Operation::Create,
                locator,
                0,
                90,
                expiry,
                ROOT_GRANT_ID,
                &body,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(create, Outcome::Unavailable);

    let rewrite = payload(ObjectKind::Revision, 2, "history rewritten");
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: rewrite.clone(),
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                locator,
                1,
                91,
                expiry,
                ROOT_GRANT_ID,
                &rewrite,
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);
    assert!(store.fetch(locator, T0).await.unwrap().is_none());
}

#[tokio::test]
async fn anchored_children_cannot_self_register_or_use_stale_head_authority() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 2, false);
    let owner = key(1);
    let reader = key(2);
    let reader_grant = GrantId::from_bytes([2; 16]);
    let head = Locator::from_bytes([0x84; 32]);
    let child = Locator::from_bytes([0x85; 32]);
    let expiry = at(Duration::from_days(30));
    assert!(
        create_head(&store, head, &owner, expiry, T0, 92)
            .await
            .is_accepted()
    );
    let old_head = store.fetch(head, T0).await.unwrap().unwrap().payload;
    let child_body = contextualize_child(
        payload(ObjectKind::Revision, 1, "forged child"),
        head,
        &old_head,
        reader_grant,
        fubix_proto::objects::GrantRecord::from_server_authority(&authority(
            reader_grant,
            &reader,
            Rights::CONTROLLER,
            expiry,
        ))
        .attribution_commitment(),
    );

    // Supplying a made-up child ACL is never a substitute for authorization by
    // the live Head, even when the same key signs both the ACL and request.
    let invented = vec![authority(reader_grant, &reader, Rights::CONTROLLER, expiry)];
    let self_registered = store
        .create(CreateCommand {
            locator: child,
            kind: ObjectKind::Revision,
            payload: child_body.clone(),
            authorities: invented.clone(),
            request: request_with_authorities_and_anchor(
                &reader,
                Operation::Create,
                child,
                1,
                93,
                expiry,
                reader_grant,
                &child_body,
                Some(&invented),
                Some(head),
            ),
            now: T0,
            control_anchor: Some(head),
        })
        .await
        .unwrap();
    assert_eq!(self_registered, Outcome::Unavailable);

    // Advance the Head, then prove that even its real owner cannot authorize a
    // child against the predecessor manifest after the CAS linearization point.
    let advanced_expiry = at(Duration::from_days(29));
    let advanced = head_transition(
        &store,
        head,
        head_payload_with_expiry(
            2,
            body_hash(b"initial"),
            Digest::from_bytes([3; 32]),
            Some(advanced_expiry),
        ),
        &owner,
        ROOT_GRANT_ID,
        advanced_expiry,
        fubix_proto::objects::HeadChange::Expiry,
        T0,
    )
    .await;
    let transition = store
        .compare_and_swap(CasCommand {
            locator: head,
            payload: advanced.clone(),
            authorities: None,
            request: request_for_current_head(
                &store,
                &owner,
                Operation::HeadExpiry,
                head,
                1,
                94,
                advanced_expiry,
                ROOT_GRANT_ID,
                &advanced,
                T0,
            )
            .await,
            now: T0,
        })
        .await
        .unwrap();
    assert!(transition.is_accepted());

    let stale = store
        .create(CreateCommand {
            locator: child,
            kind: ObjectKind::Revision,
            payload: child_body.clone(),
            authorities: Vec::new(),
            request: request_with_authorities_and_anchor(
                &owner,
                Operation::Create,
                child,
                1,
                95,
                expiry,
                ROOT_GRANT_ID,
                &child_body,
                Some(&[]),
                Some(head),
            ),
            now: T0,
            control_anchor: Some(head),
        })
        .await
        .unwrap();
    assert_eq!(stale, Outcome::Unavailable);
    assert!(store.fetch(child, T0).await.unwrap().is_none());
}

#[tokio::test]
async fn shortening_head_expiry_atomically_gates_existing_children() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 2, false);
    let owner = key(1);
    let head = Locator::from_bytes([0x86; 32]);
    let child = Locator::from_bytes([0x87; 32]);
    let initial_expiry = at(Duration::from_days(30));
    assert!(
        create_head(&store, head, &owner, initial_expiry, T0, 96)
            .await
            .is_accepted()
    );
    let initial_head = store.fetch(head, T0).await.unwrap().unwrap().payload;
    let child_body = contextualize_child(
        payload(ObjectKind::Revision, 1, "retained ciphertext"),
        head,
        &initial_head,
        ROOT_GRANT_ID,
        fubix_proto::objects::GrantRecord::from_server_authority(&authority(
            ROOT_GRANT_ID,
            &owner,
            Rights::CONTROLLER,
            T0.saturating_add(MAX_LIFETIME),
        ))
        .attribution_commitment(),
    );
    assert!(
        store
            .create(CreateCommand {
                locator: child,
                kind: ObjectKind::Revision,
                payload: child_body.clone(),
                authorities: Vec::new(),
                request: request_with_authorities_and_anchor(
                    &owner,
                    Operation::Create,
                    child,
                    1,
                    97,
                    initial_expiry,
                    ROOT_GRANT_ID,
                    &child_body,
                    Some(&[]),
                    Some(head),
                ),
                now: T0,
                control_anchor: Some(head),
            })
            .await
            .unwrap()
            .is_accepted()
    );
    assert!(store.fetch(child, T0).await.unwrap().is_some());

    let shortened_expiry = at(Duration::from_days(1));
    let shortened = head_transition(
        &store,
        head,
        head_payload_with_expiry(
            2,
            body_hash(b"initial"),
            Digest::from_bytes([3; 32]),
            Some(shortened_expiry),
        ),
        &owner,
        ROOT_GRANT_ID,
        shortened_expiry,
        fubix_proto::objects::HeadChange::Expiry,
        T0,
    )
    .await;
    let outcome = store
        .compare_and_swap(CasCommand {
            locator: head,
            payload: shortened.clone(),
            authorities: None,
            request: request_for_current_head(
                &store,
                &owner,
                Operation::HeadExpiry,
                head,
                1,
                98,
                shortened_expiry,
                ROOT_GRANT_ID,
                &shortened,
                T0,
            )
            .await,
            now: T0,
        })
        .await
        .unwrap();
    assert!(outcome.is_accepted());

    let after = shortened_expiry.saturating_add(Duration::from_secs(1));
    assert!(store.fetch(head, after).await.unwrap().is_none());
    assert!(
        store.fetch(child, after).await.unwrap().is_none(),
        "the child's retained ciphertext must not outlive its live Head gate",
    );
}

#[tokio::test]
async fn genesis_rejects_a_preseeded_purge_authority() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 4, false);
    let owner = key(1);
    let former = key(2);
    let newcomer = key(3);
    let former_grant = GrantId::from_bytes([2; 16]);
    let newcomer_grant = GrantId::from_bytes([3; 16]);
    let head = Locator::from_bytes([91; 32]);
    let child = Locator::from_bytes([92; 32]);
    let expiry = at(Duration::from_days(30));
    let selection = Digest::from_bytes([11; 32]);

    let initial = contextualize_head(
        head_payload(1, selection, Digest::from_bytes([20; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        None,
        fubix_proto::objects::HeadChange::Genesis,
    );
    let mut authorities = vec![
        authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry),
        authority(former_grant, &former, Rights::CONTROLLER, expiry),
    ];
    let seeded = store
        .create(CreateCommand {
            locator: head,
            kind: ObjectKind::Head,
            payload: initial.clone(),
            authorities: authorities.clone(),
            request: request_with_authorities(
                &owner,
                Operation::Create,
                head,
                0,
                100,
                expiry,
                ROOT_GRANT_ID,
                &initial,
                Some(&authorities),
            ),
            now: T0,
            control_anchor: None,
        })
        .await
        .unwrap();
    assert_eq!(seeded, Outcome::Unavailable);
    if seeded == Outcome::Unavailable {
        // The legacy post-seeding scenario below is unreachable in v10.
        return;
    }

    let child_body = contextualize_child(
        payload(ObjectKind::Revision, 1, "old child"),
        head,
        &initial,
        ROOT_GRANT_ID,
        fubix_proto::objects::GrantRecord::from_server_authority(&authorities[0])
            .attribution_commitment(),
    );
    assert!(
        store
            .create(CreateCommand {
                locator: child,
                kind: ObjectKind::Revision,
                payload: child_body.clone(),
                authorities: Vec::new(),
                request: request_with_authorities_and_anchor(
                    &owner,
                    Operation::Create,
                    child,
                    1,
                    101,
                    expiry,
                    ROOT_GRANT_ID,
                    &child_body,
                    Some(&[]),
                    Some(head),
                ),
                now: T0,
                control_anchor: Some(head),
            })
            .await
            .unwrap()
            .is_accepted()
    );

    authorities[1].revoked = true;
    let revoked_head = contextualize_head(
        head_payload(2, selection, Digest::from_bytes([21; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        Some(&initial),
        fubix_proto::objects::HeadChange::Grants,
    );
    assert!(
        store
            .compare_and_swap(CasCommand {
                locator: head,
                payload: revoked_head.clone(),
                authorities: Some(authorities.clone()),
                request: request_with_authorities(
                    &owner,
                    Operation::HeadRevoke,
                    head,
                    1,
                    102,
                    expiry,
                    ROOT_GRANT_ID,
                    &revoked_head,
                    Some(&authorities),
                ),
                now: T0,
            })
            .await
            .unwrap()
            .is_accepted()
    );

    let targets = vec![child];
    let old_manifest = manifest(&targets);
    let refused = store
        .purge(PurgeCommand {
            compaction: None,
            locator: head,
            targets: targets.clone(),
            request: request_for_current_head(
                &store,
                &former,
                Operation::Purge,
                head,
                2,
                103,
                Timestamp::EPOCH,
                former_grant,
                &fubix_proto::wire::purge_body(&old_manifest, 0, false, &targets),
                T0,
            )
            .await,
            now: T0,
            manifest: old_manifest,
            batch_index: 0,
            finalize: false,
        })
        .await
        .unwrap();
    assert_eq!(refused, Outcome::Unavailable);
    assert!(store.fetch(child, T0).await.unwrap().is_some());

    authorities.push(authority(
        newcomer_grant,
        &newcomer,
        Rights::CONTROLLER,
        expiry,
    ));
    let delegated_head = contextualize_head(
        head_payload(3, selection, Digest::from_bytes([22; 32])),
        &owner,
        ROOT_GRANT_ID,
        expiry,
        Some(&revoked_head),
        fubix_proto::objects::HeadChange::Grants,
    );
    assert!(
        store
            .compare_and_swap(CasCommand {
                locator: head,
                payload: delegated_head.clone(),
                authorities: Some(authorities.clone()),
                request: request_with_authorities(
                    &owner,
                    Operation::HeadDelegate,
                    head,
                    2,
                    104,
                    expiry,
                    ROOT_GRANT_ID,
                    &delegated_head,
                    Some(&authorities),
                ),
                now: T0,
            })
            .await
            .unwrap()
            .is_accepted()
    );

    let new_manifest = manifest(&targets);
    assert!(
        store
            .purge(PurgeCommand {
                compaction: None,
                locator: head,
                targets: targets.clone(),
                request: request_for_current_head(
                    &store,
                    &newcomer,
                    Operation::Purge,
                    head,
                    3,
                    105,
                    Timestamp::EPOCH,
                    newcomer_grant,
                    &fubix_proto::wire::purge_body(&new_manifest, 0, false, &targets),
                    T0,
                )
                .await,
                now: T0,
                manifest: new_manifest,
                batch_index: 0,
                finalize: false,
            })
            .await
            .unwrap()
            .is_accepted()
    );
    assert!(store.fetch(child, T0).await.unwrap().is_none());

    // A client that never sends the signed final marker cannot pin manifest
    // progress in the anchor shard indefinitely.
    let after_replay_window = T0
        .saturating_add(fubix_store::NONCE_RETENTION)
        .saturating_add(Duration::from_secs(1));
    let report = store.collect(after_replay_window, 128).await.unwrap();
    assert_eq!(report.purge_batches_reclaimed, 1);
}

/// The signature covers the body, so a payload swapped in transit is refused.
#[tokio::test]
async fn a_payload_that_does_not_match_its_signature_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let locator = Locator::from_bytes([95; 32]);
    let expiry = at(Duration::from_days(30));
    create_head(&store, locator, &owner, expiry, T0, 1).await;

    let signed_body = payload(ObjectKind::Head, 2, "the payload that was signed");
    let swapped_body = payload(ObjectKind::Head, 2, "a payload substituted in flight");
    let outcome = store
        .compare_and_swap(CasCommand {
            locator,
            payload: swapped_body,
            authorities: None,
            request: request(
                &owner,
                Operation::HeadEdit,
                locator,
                1,
                96,
                expiry,
                ROOT_GRANT_ID,
                &signed_body,
            ),
            now: T0,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Rejected(RejectionCode::Malformed));
}

/// A protocol-valid custom client cannot bypass the retained-purge policy at
/// the direct Store boundary. Rejection leaves every object intact, while the
/// separately typed whole-Drop Delete remains available.
#[tokio::test]
async fn direct_retained_purge_is_fail_closed_without_blocking_delete() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 4, false);
    let owner = key(1);
    let stranger = key(150);
    let expiry = at(Duration::from_days(30));

    let head = Locator::from_bytes([100; 32]);
    create_head(&store, head, &owner, expiry, T0, 1).await;
    let head_payload = store.fetch(head, T0).await.unwrap().unwrap().payload;

    // Revisions spread over shards, sharing the owner's authority.
    let mut revisions = Vec::new();
    for index in 0..8u8 {
        let locator = Locator::from_bytes([index; 32]);
        let body = contextualize_child(
            payload(ObjectKind::Revision, 1, "revision"),
            head,
            &head_payload,
            ROOT_GRANT_ID,
            fubix_proto::objects::GrantRecord::from_server_authority(&authority(
                ROOT_GRANT_ID,
                &owner,
                Rights::CONTROLLER,
                T0.saturating_add(MAX_LIFETIME),
            ))
            .attribution_commitment(),
        );
        store
            .create(CreateCommand {
                locator,
                kind: ObjectKind::Revision,
                payload: body.clone(),
                authorities: Vec::new(),
                request: request_with_authorities_and_anchor(
                    &owner,
                    Operation::Create,
                    locator,
                    1,
                    110 + index,
                    expiry,
                    ROOT_GRANT_ID,
                    &body,
                    Some(&[]),
                    Some(head),
                ),
                now: T0,
                control_anchor: Some(head),
            })
            .await
            .unwrap();
        revisions.push(locator);
    }

    // One object belonging to somebody else, named as a target anyway.
    let foreign = Locator::from_bytes([200; 32]);
    let foreign_head = Locator::from_bytes([201; 32]);
    create_head(&store, foreign_head, &stranger, expiry, T0, 129).await;
    let foreign_head_payload = store
        .fetch(foreign_head, T0)
        .await
        .unwrap()
        .unwrap()
        .payload;
    let body = contextualize_child(
        payload(ObjectKind::Revision, 1, "not yours"),
        foreign_head,
        &foreign_head_payload,
        ROOT_GRANT_ID,
        fubix_proto::objects::GrantRecord::from_server_authority(&authority(
            ROOT_GRANT_ID,
            &stranger,
            Rights::CONTROLLER,
            T0.saturating_add(MAX_LIFETIME),
        ))
        .attribution_commitment(),
    );
    store
        .create(CreateCommand {
            locator: foreign,
            kind: ObjectKind::Revision,
            payload: body.clone(),
            authorities: Vec::new(),
            request: request_with_authorities_and_anchor(
                &stranger,
                Operation::Create,
                foreign,
                1,
                130,
                expiry,
                ROOT_GRANT_ID,
                &body,
                Some(&[]),
                Some(foreign_head),
            ),
            now: T0,
            control_anchor: Some(foreign_head),
        })
        .await
        .unwrap();

    let targets = revisions.clone();
    let purge_manifest = manifest(&targets);
    let outcome = store
        .purge(PurgeCommand {
            compaction: None,
            locator: head,
            targets: targets.clone(),
            request: request_for_current_head(
                &store,
                &owner,
                Operation::Purge,
                head,
                1,
                140,
                Timestamp::EPOCH,
                ROOT_GRANT_ID,
                &fubix_proto::wire::purge_body(&purge_manifest, 0, true, &targets),
                T0,
            )
            .await,
            now: T0,
            manifest: purge_manifest,
            batch_index: 0,
            finalize: true,
        })
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unavailable);

    assert!(store.fetch(head, T0).await.unwrap().is_some());
    for locator in revisions {
        assert!(
            store.fetch(locator, T0).await.unwrap().is_some(),
            "rejected purge removed an authorized target"
        );
    }
    assert!(
        store.fetch(foreign, T0).await.unwrap().is_some(),
        "naming a locator must not confer authority over it"
    );

    let delete_manifest = manifest(&[]);
    let deleted = store
        .purge(PurgeCommand {
            compaction: None,
            locator: head,
            targets: Vec::new(),
            request: request_for_current_head(
                &store,
                &owner,
                Operation::Delete,
                head,
                1,
                141,
                Timestamp::EPOCH,
                ROOT_GRANT_ID,
                &fubix_proto::wire::purge_body(&delete_manifest, 0, true, &[]),
                T0,
            )
            .await,
            now: T0,
            manifest: delete_manifest,
            batch_index: 0,
            finalize: true,
        })
        .await
        .unwrap();
    assert!(matches!(deleted, Outcome::Terminal(_)));
    assert!(store.fetch(head, T0).await.unwrap().is_none());
    assert!(store.fetch(foreign, T0).await.unwrap().is_some());
}

/// Collection reclaims expired objects and leaves a tombstone in their place.
#[tokio::test]
async fn collection_is_bounded_and_leaves_tombstones() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 1, false);
    let owner = key(1);
    let expiry = at(Duration::from_days(1));

    for index in 0..40u8 {
        let locator = Locator::from_bytes([index; 32]);
        create_head(&store, locator, &owner, expiry, T0, index).await;
    }

    let after = expiry.saturating_add(Duration::from_secs(1));
    let first = store.collect(after, 10).await.unwrap();
    assert_eq!(first.objects_expired, 10);
    assert!(first.more_work);

    let mut total = first.objects_expired;
    loop {
        let report = store.collect(after, 10).await.unwrap();
        total += report.objects_expired;
        if report.is_empty() {
            break;
        }
    }
    assert_eq!(total, 40);

    let consistency = store.check(false).await.unwrap();
    assert_eq!(consistency.objects, 0);
    assert_eq!(consistency.tombstones, 40);
    assert!(consistency.is_consistent());
}

/// `R-STORAGE-01`: the store is internally consistent, and says so checkably.
#[tokio::test]
async fn a_healthy_store_reports_consistency() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 2, false);
    let owner = key(1);
    for index in 0..16u8 {
        let locator = Locator::from_bytes([index; 32]);
        create_head(
            &store,
            locator,
            &owner,
            at(Duration::from_days(10)),
            T0,
            index,
        )
        .await;
    }
    let report = store.check(true).await.unwrap();
    assert_eq!(report.objects, 16);
    assert!(report.is_consistent());
    assert_eq!(report.missing_index, 0);
    assert_eq!(report.orphan_payloads, 0);
}

/// Mutations coalesce into shared commits under concurrency, which is the whole
/// point of the batching writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writes_share_durable_commits() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(store(&directory, 1, true));
    let expiry = at(Duration::from_days(10));

    let mut handles = Vec::new();
    for index in 0..128u16 {
        let store = Arc::clone(&store);
        handles.push(tokio::spawn(async move {
            let mut bytes = [0u8; 32];
            bytes[0] = u8::try_from(index >> 8).unwrap();
            bytes[1] = u8::try_from(index & 0xFF).unwrap();
            let locator = Locator::from_bytes(bytes);
            let owner = key(1);
            let body = contextualize_head(
                payload(ObjectKind::Head, 1, "batched"),
                &owner,
                ROOT_GRANT_ID,
                expiry,
                None,
                fubix_proto::objects::HeadChange::Genesis,
            );
            let authorities = vec![authority(ROOT_GRANT_ID, &owner, Rights::CONTROLLER, expiry)];
            let mut nonce = [0u8; 16];
            nonce[0] = u8::try_from(index >> 8).unwrap();
            nonce[1] = u8::try_from(index & 0xFF).unwrap();
            store
                .create(CreateCommand {
                    locator,
                    kind: ObjectKind::Head,
                    payload: body.clone(),
                    authorities: authorities.clone(),
                    request: RequestContext {
                        protocol_version: fubix_proto::suite::PROTOCOL_VERSION,
                        operation: Operation::Create,
                        locator,
                        expected_generation: 0,
                        request_nonce: RequestNonce::from_bytes(nonce),
                        body_hash: body_hash(&body),
                        authority_set_hash: fubix_proto::wire::authority_set_hash(Some(
                            &authorities,
                        )),
                        requested_expiry: expiry,
                        grant_id: ROOT_GRANT_ID,
                        key_epoch: 0,
                        control_anchor: None,
                        expected_manifest: None,
                        object_kind: ObjectKind::Head,
                    }
                    .sign(&owner),
                    now: T0,
                    control_anchor: None,
                })
                .await
                .unwrap()
        }));
    }
    for handle in handles {
        assert!(handle.await.unwrap().is_accepted());
    }
    store.flush().await.unwrap();

    let stats = store.stats();
    assert_eq!(stats.mutations, 128);
    assert!(stats.commits >= 1);
    assert!(
        stats.commits < 128,
        "128 concurrent writes should not require 128 separate fsyncs (took {})",
        stats.commits
    );
}

/// Sharding spreads objects, and every shard answers for its own keys.
#[tokio::test]
async fn objects_distribute_across_shards() {
    let directory = tempfile::tempdir().unwrap();
    let store = store(&directory, 8, false);
    assert_eq!(store.shard_count(), 8);

    let owner = key(1);
    let expiry = at(Duration::from_days(10));
    for index in 0..64u8 {
        let mut bytes = [0u8; 32];
        bytes[0] = index;
        bytes[1] = index.wrapping_mul(31);
        let locator = Locator::from_bytes(bytes);
        create_head(&store, locator, &owner, expiry, T0, index).await;
        assert!(store.fetch(locator, T0).await.unwrap().is_some());
    }
    let report = store.check(false).await.unwrap();
    assert_eq!(report.objects, 64);
}

/// A configuration that cannot give the intended behaviour is refused, not
/// silently rounded into something else.
#[test]
fn invalid_configurations_are_refused() {
    let directory = tempfile::tempdir().unwrap();
    for shards in [0usize, 3, 6, 2048] {
        let mut config = StoreConfig::new(directory.path());
        config.shards = shards;
        assert!(
            Store::open(&config).is_err(),
            "shard count {shards} should be refused"
        );
    }
    let mut config = StoreConfig::new(directory.path());
    config.max_batch = 0;
    assert!(Store::open(&config).is_err());
}

/// `R-STORAGE-01`, `A-15`: a process that dies without shutting down must lose
/// nothing that was reported durable.
///
/// This is a real crash, not a simulated one: the test re-executes itself as a
/// child, the child writes, flushes, and calls `abort()`, and the parent then
/// reopens the same store and checks that every committed object is present and
/// the tables are mutually consistent. Simulating a crash by dropping a handle
/// tests the shutdown path; only killing the process tests the commit path.
#[test]
fn a_killed_process_loses_nothing_it_reported_durable() {
    const CHILD_ENV: &str = "FUBIX_CRASH_TEST_DIR";
    const OBJECTS: u8 = 32;

    fn locator_of(index: u8) -> Locator {
        let mut bytes = [0u8; 32];
        bytes[0] = index;
        bytes[1] = index.wrapping_mul(37);
        Locator::from_bytes(bytes)
    }

    // --- child role: write durably, then die without cleanup -----------------
    if let Ok(directory) = std::env::var(CHILD_ENV) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut config = StoreConfig::new(&directory);
            config.shards = 4;
            config.durable = true;
            let store = Store::open(&config).unwrap();
            let owner = key(1);
            for index in 0..OBJECTS {
                let outcome = create_head(
                    &store,
                    locator_of(index),
                    &owner,
                    at(Duration::from_days(10)),
                    T0,
                    index,
                )
                .await;
                assert!(outcome.is_accepted());
            }
            store.flush().await.unwrap();
            // Keep the store and writer threads alive until abrupt termination.
            // No shutdown, unwinding or destructors precede the crash.
            std::process::abort();
        });
    }

    // --- parent role ---------------------------------------------------------
    let directory = tempfile::tempdir().unwrap();
    let executable = std::env::current_exe().unwrap();
    let status = std::process::Command::new(executable)
        .args([
            "--exact",
            "a_killed_process_loses_nothing_it_reported_durable",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, directory.path())
        .env("RUST_BACKTRACE", "0")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "the child was supposed to abort, not exit cleanly"
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut config = StoreConfig::new(directory.path());
        config.shards = 4;
        config.durable = true;
        let store = Store::open(&config).unwrap();

        for index in 0..OBJECTS {
            let fetched = store
                .fetch(locator_of(index), T0)
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("object {index} was lost across the crash"));
            assert_eq!(fetched.record.generation, 1);
            assert_eq!(
                fetched.record.absolute_max_expiry,
                T0.saturating_add(MAX_LIFETIME)
            );
            fetched.into_wire().unwrap();
        }

        let report = store.check(true).await.unwrap();
        assert_eq!(report.objects, u64::from(OBJECTS));
        assert!(
            report.is_consistent(),
            "the store was inconsistent after a crash: {report:?}"
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn caps_hold_across_shards_and_reopen() {
    let owner = key(1);
    let expiry = at(Duration::from_days(10));
    let command = |index| head_command(Locator::from_bytes([index; 32]), &owner, expiry, T0, index);
    let size = command(0).payload.len() as u64;
    for (objects, bytes) in [(Some(3), None), (None, Some(size * 3))] {
        let directory = tempfile::tempdir().unwrap();
        let mut config = StoreConfig::new(directory.path());
        config.shards = 4;
        config.max_total_objects = objects;
        config.max_total_bytes = bytes;
        let store = Arc::new(Store::open(&config).unwrap());
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..24 {
            let store = store.clone();
            let command = command(index);
            tasks.spawn(async move { store.create(command).await });
        }
        let mut accepted = 0;
        while let Some(result) = tasks.join_next().await {
            match result.unwrap() {
                Ok(outcome) => {
                    assert!(outcome.is_accepted());
                    accepted += 1;
                }
                Err(fubix_store::StoreError::StorageFull) => (),
                Err(error) => panic!("unexpected failure: {error}"),
            }
        }
        assert_eq!(accepted, 3);
        drop(store);
        let reopened = Store::open(&config).unwrap();
        assert_eq!(reopened.usage().live_objects, 3);
        assert_eq!(reopened.usage().live_bytes, size * 3);
        assert!(matches!(
            reopened.create(command(30)).await,
            Err(fubix_store::StoreError::StorageFull)
        ));
    }
}
