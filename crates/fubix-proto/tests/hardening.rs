//! Phase 1A cryptographic, codec, and invariant hardening regressions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fubix_proto::Capability;
use fubix_proto::codec::{CodecError, Decode, Encode, Reader, Writer};
use fubix_proto::compress::{self, CompressError, MAX_DECOMPRESSED};
use fubix_proto::crypto::{Digest, Signature, SigningKey, SymmetricKey};
use fubix_proto::ids::{GrantId, Locator, ROOT_GRANT_ID};
use fubix_proto::keys::{DropRoot, DropSecrets};
use fubix_proto::objects::{
    AttributionMode, AuthorizationRef, CatalogAuthority, CatalogDescriptor, Checkpoint,
    CheckpointFreshness, EpochCutover, GrantRecord, HeadChange, HeadState, PriorHistoryPolicy,
    WitnessCheckpoint, reseal_head, seal_head,
};
use fubix_proto::padding::{self, PaddingError, Profile};
use fubix_proto::rights::Rights;
use fubix_proto::suite::{Suite, Version};
use fubix_proto::time::{Duration, Lifetime, Timestamp};
use fubix_proto::wire::QuotaResponse;
use fubix_proto::witness::{MerkleLog, WitnessPolicy};

#[test]
fn array_reader_collect_does_not_preallocate_from_untrusted_length() {
    // CBOR array claiming 4,096 items with zero trailing bytes.
    let mut writer = Writer::with_capacity(8);
    let _arr = writer.array(4096);
    let wire = writer.into_vec();
    let mut reader = Reader::new(&wire);
    let err = reader
        .array(4096)
        .expect("array header decodes")
        .collect(Locator::decode)
        .unwrap_err();
    assert!(matches!(err, CodecError::Truncated { .. }));
}

#[test]
fn witness_policy_decode_rejects_unsorted_wire_pins() {
    let k1 = SigningKey::from_seed(&SymmetricKey::new([1; 32])).verifying_key();
    let k2 = SigningKey::from_seed(&SymmetricKey::new([2; 32])).verifying_key();
    let (low, high) = if k1.to_bytes() < k2.to_bytes() {
        (k1, k2)
    } else {
        (k2, k1)
    };
    let mut writer = Writer::with_capacity(96);
    let mut map = writer.map(2);
    let mut pins = map.key(1).array(2);
    high.encode(pins.item());
    low.encode(pins.item());
    pins.finish();
    map.key(2).uint(1);
    map.finish();

    let err = WitnessPolicy::from_canonical(&writer.into_vec()).unwrap_err();
    assert!(matches!(err, CodecError::Invalid(_)));
}

#[test]
fn witness_policy_verify_ignores_invalid_shadow_receipt_before_valid_one() {
    let signer = SigningKey::from_seed(&SymmetricKey::new([7; 32]));
    let policy = WitnessPolicy::new(vec![signer.verifying_key()], 1).expect("valid policy");
    let manifest_digest = Digest::from_bytes([0x42; 32]);
    let mut log = MerkleLog::new();
    log.append(&WitnessCheckpoint::leaf_bytes(2, manifest_digest));
    let valid = WitnessCheckpoint {
        manifest_generation: 2,
        manifest_digest,
        leaf_index: 0,
        tree_head: log.sign(&signer, Timestamp::from_secs(1_700_000_000)),
        inclusion_proof: log.inclusion_proof(0).expect("inclusion"),
        consistency_proof: Vec::new(),
    };
    let mut bogus = valid.clone();
    bogus.tree_head.signature = Signature::from_bytes([0u8; 64]);

    let quorum = policy.verify(&[bogus, valid], 2, manifest_digest, &[]);
    assert!(quorum.accepted());
    assert_eq!(quorum.verified, 1);
}

#[test]
fn reseal_head_rejects_empty_or_multi_head_repair_without_panicking() {
    let secrets = DropSecrets::generate().expect("random secrets");
    let signer = secrets.authority.signing_key();
    let locator_key = secrets.root.locator_key();
    let head_locator = locator_key.head();
    let now = Timestamp::from_secs(1_700_000_000);
    let lifetime = Lifetime::new(now);
    let root_grant = GrantRecord::root(
        signer.verifying_key(),
        signer.verifying_key(),
        lifetime.absolute_max_expiry(),
    );
    let previous = HeadState::initial(
        Version::with_suite(Suite::Classical),
        lifetime,
        now.saturating_add(Duration::from_secs(3600)),
        AttributionMode::Audit,
        Profile::PowerOfTwo,
        root_grant,
    );
    let previous_sealed = seal_head(
        head_locator,
        &locator_key,
        secrets.scope,
        &previous,
        &signer,
        ROOT_GRANT_ID,
    )
    .expect("seal genesis");

    let mut next = previous.clone();
    next.generation = 2;
    next.selection_lineage = 2;
    next.authorization = Some(AuthorizationRef {
        locator: Locator::from_bytes([9; 32]),
        commitment: Digest::from_bytes([0x11; 32]),
    });
    next.cutover = Some(EpochCutover {
        new_epoch: previous.key_epoch,
        snapshot: Digest::from_bytes([0x22; 32]),
        history_floor: Digest::from_bytes([0x22; 32]),
        parent_manifest: previous_sealed
            .header
            .head_manifest
            .expect("manifest")
            .commitment(),
        parent_generation: 1,
        previous_heads: previous.heads.clone(),
        visibility_floor: None,
        visibility_snapshot: Vec::new(),
        prior_history: PriorHistoryPolicy::Quarantined,
    });
    // Empty `next.heads` previously panicked with index out of bounds.
    next.heads.clear();
    let err = reseal_head(
        head_locator,
        &locator_key,
        &previous_sealed,
        &previous,
        &next,
        HeadChange::Repair,
        &signer,
        ROOT_GRANT_ID,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        fubix_proto::objects::ObjectError::Malformed(CodecError::Invalid(_))
    ));
}

#[test]
fn pad_with_floor_rejects_excessive_floor_without_overflow() {
    assert_eq!(
        padding::pad_with_floor(Profile::PowerOfTwo, b"hello", usize::MAX),
        Err(PaddingError::TooLarge { len: usize::MAX })
    );
    assert_eq!(
        padding::pad_with_floor(Profile::Padme, b"hello", (4 << 20) + 1),
        Err(PaddingError::TooLarge { len: (4 << 20) + 1 })
    );
}

#[test]
fn compress_rejects_oversized_raw_and_trailing_deflate_garbage() {
    let mut raw_oversized = vec![0u8; MAX_DECOMPRESSED + 2];
    raw_oversized[0] = 0; // RAW marker
    assert_eq!(
        compress::decompress(&raw_oversized),
        Err(CompressError::TooLarge)
    );

    let mut compressed = compress::compress(&b"compressible text ".repeat(100));
    assert_eq!(compressed[0], 1, "must be DEFLATE framed");
    compressed.extend_from_slice(b"trailing-garbage");
    assert_eq!(
        compress::decompress(&compressed),
        Err(CompressError::Malformed)
    );
}

#[test]
fn catalog_authority_and_locator_debug_redact_sensitive_values() {
    let secrets = DropSecrets::generate().expect("secrets");
    let cap = Capability::owner(
        Version::with_suite(Suite::Classical),
        secrets.scope,
        DropRoot::from_secret(SymmetricKey::new(*secrets.root.expose())),
        secrets.authority,
    );
    let fragment = cap.to_fragment();
    let authority = CatalogAuthority {
        rights: Rights::CONTROLLER,
        grant_id: GrantId::from_bytes([0; 16]),
        capability: fragment.clone(),
    };
    let rendered = format!("{authority:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains(&fragment));

    let locator = Locator::from_bytes([0xAB; 32]);
    let locator_debug = format!("{locator:?}");
    assert!(!locator_debug.contains(&locator.to_base32()));
    assert!(locator_debug.contains(&locator.short()));
}

#[test]
fn quota_response_decode_rejects_difficulty_above_max() {
    let mut writer = Writer::with_capacity(32);
    let mut map = writer.map(2);
    map.key(1).uint(2);
    let mut inner = map.key(2).map(1);
    inner.key(1).uint(255);
    inner.finish();
    map.finish();
    let err = QuotaResponse::from_canonical(&writer.into_vec()).unwrap_err();
    assert!(matches!(err, CodecError::Invalid(_)));
}

#[test]
fn catalog_descriptor_rejects_duplicate_recovery_checkpoints() {
    let secrets = DropSecrets::generate().expect("secrets");
    let cap = Capability::owner(
        Version::with_suite(Suite::Classical),
        secrets.scope,
        DropRoot::from_secret(SymmetricKey::new(*secrets.root.expose())),
        secrets.authority,
    );
    let checkpoint = Checkpoint {
        generation: 2,
        manifest_digest: Digest::from_bytes([0x33; 32]),
        authority_commitment: Digest::from_bytes([0x44; 32]),
        absolute_max_expiry: Timestamp::from_secs(1_700_086_400),
        observed_at: Timestamp::from_secs(1_700_000_000),
        witness_tree_heads: Vec::new(),
    };
    let descriptor = CatalogDescriptor {
        scope: secrets.scope,
        head_locator: cap.head_locator().expect("locator"),
        authorities: vec![CatalogAuthority {
            rights: cap.rights,
            grant_id: GrantId::from_bytes([0; 16]),
            capability: cap.to_fragment(),
        }],
        title: Some("dup".to_owned()),
        tags: Vec::new(),
        created_at: Timestamp::from_secs(1_700_000_000),
        expiry: Timestamp::from_secs(1_700_003_600),
        absolute_max_expiry: Timestamp::from_secs(1_700_086_400),
        checkpoint: None,
        recovery_checkpoints: vec![checkpoint.clone(), checkpoint],
        freshness: CheckpointFreshness::Unanchored,
    };
    let wire = descriptor.to_canonical();
    let err = CatalogDescriptor::from_canonical(&wire).unwrap_err();
    assert!(matches!(err, CodecError::Invalid(_)));
}
