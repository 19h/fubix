//! Property-based tests covering canonical CBOR round-trips, single-byte
//! mutation rejection, padding invariants, compression framing, Shamir secret
//! sharing, AEAD key commitment, and Merkle consistency proofs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fubix_proto::codec::{Decode, Encode};
use fubix_proto::compress;
use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey, aead};
use fubix_proto::keys::RecoveryKey;
use fubix_proto::objects::{Document, DocumentFile, MediaKind, WitnessCheckpoint};
use fubix_proto::padding::{self, MIN_CLASS, Profile};
use fubix_proto::recovery;
use fubix_proto::time::Timestamp;
use fubix_proto::witness::{
    MerkleLog, SignedTreeHead, leaf_hash, verify_consistency, verify_inclusion,
};
use proptest::prelude::*;

fn media_kind_strategy() -> impl Strategy<Value = MediaKind> {
    prop_oneof![
        Just(MediaKind::PlainText),
        Just(MediaKind::Markdown),
        "[a-z0-9_-]{0,16}".prop_map(|language| MediaKind::Code { language }),
        "[a-z]{1,10}/[a-z0-9.+-]{1,16}".prop_map(|media_type| MediaKind::Binary { media_type }),
    ]
}

fn document_file_strategy() -> impl Strategy<Value = DocumentFile> {
    (
        "[a-zA-Z0-9._-]{1,32}",
        media_kind_strategy(),
        proptest::collection::vec(any::<u8>(), 0..512),
    )
        .prop_map(|(name, kind, content)| DocumentFile {
            name,
            kind,
            content,
        })
}

fn document_strategy() -> impl Strategy<Value = Document> {
    (
        proptest::option::of("[a-zA-Z0-9 _.,:-]{0,64}"),
        proptest::collection::vec(document_file_strategy(), 0..6),
    )
        .prop_map(|(title, files)| Document { title, files })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn canonical_document_round_trips_and_is_deterministic(doc in document_strategy()) {
        let encoded = doc.to_canonical();
        let decoded = Document::from_canonical(&encoded).expect("canonical document must decode");
        prop_assert_eq!(&decoded, &doc);
        prop_assert_eq!(decoded.to_canonical(), encoded);
    }

    #[test]
    fn canonical_document_rejects_trailing_bytes_and_truncation(
        doc in document_strategy(),
        extra in 0u8..=255,
    ) {
        let encoded = doc.to_canonical();
        let mut extended = encoded.clone();
        extended.push(extra);
        prop_assert!(Document::from_canonical(&extended).is_err());

        if !encoded.is_empty() {
            let truncated = &encoded[..encoded.len() - 1];
            prop_assert!(Document::from_canonical(truncated).is_err());
        }
    }

    #[test]
    fn padding_round_trips_obeys_class_and_rejects_nonzero_tail(
        payload in proptest::collection::vec(any::<u8>(), 0..20_000),
        use_padme in any::<bool>(),
        corrupt_byte in 1u8..=255,
    ) {
        let profile = if use_padme { Profile::Padme } else { Profile::PowerOfTwo };
        let padded = padding::pad(profile, &payload).expect("small payload always pads");
        prop_assert!(padded.len() >= MIN_CLASS);
        prop_assert!(padded.len() >= payload.len() + 4);
        prop_assert_eq!(profile.class_for(padded.len()), padded.len());

        let unpadded = padding::unpad(&padded).expect("padded buffer must unpad");
        prop_assert_eq!(unpadded, payload.as_slice());

        // Flipping any byte in the zero-padding tail must fail closed.
        let tail_start = payload.len() + 4;
        if tail_start < padded.len() {
            let mut tampered = padded.clone();
            tampered[tail_start] = corrupt_byte;
            prop_assert_eq!(padding::unpad(&tampered), Err(padding::PaddingError::NonZeroPadding));
        }
    }

    #[test]
    fn padding_with_floor_never_shrinks_below_floor(
        payload in proptest::collection::vec(any::<u8>(), 0..8_192),
        floor in 0usize..32_768,
        use_padme in any::<bool>(),
    ) {
        let profile = if use_padme { Profile::Padme } else { Profile::PowerOfTwo };
        let padded = padding::pad_with_floor(profile, &payload, floor).unwrap();
        prop_assert!(padded.len() >= floor);
        prop_assert_eq!(padding::unpad(&padded).unwrap(), payload.as_slice());
    }

    #[test]
    fn compression_round_trips_and_never_expands_by_more_than_one_byte(
        data in proptest::collection::vec(any::<u8>(), 0..16_384),
    ) {
        let framed = compress::compress(&data);
        prop_assert!(framed.len() <= data.len() + 1);
        let restored = compress::decompress(&framed).expect("compressed frame must decompress");
        prop_assert_eq!(restored, data);
    }

    #[test]
    fn aead_round_trips_and_rejects_any_single_bit_flip_or_wrong_key(
        key_bytes in any::<[u8; 32]>(),
        other_key_bytes in any::<[u8; 32]>(),
        aad in proptest::collection::vec(any::<u8>(), 0..128),
        plaintext in proptest::collection::vec(any::<u8>(), 0..2_048),
        flip_pos in any::<proptest::sample::Index>(),
        flip_bit in 0u8..8,
    ) {
        let key = SymmetricKey::new(key_bytes);
        let sealed = aead::seal(&key, &aad, &plaintext).expect("seal succeeds");
        let opened = aead::open(&key, &aad, &sealed).expect("open succeeds");
        prop_assert_eq!(opened, plaintext);

        let mut tampered = sealed.clone();
        let idx = flip_pos.index(tampered.len());
        tampered[idx] ^= 1u8 << flip_bit;
        prop_assert!(aead::open(&key, &aad, &tampered).is_err());

        if other_key_bytes != key_bytes {
            let wrong = SymmetricKey::new(other_key_bytes);
            prop_assert!(aead::open(&wrong, &aad, &sealed).is_err());
        }
    }

    #[test]
    fn shamir_split_and_combine_satisfy_threshold_invariants(
        secret_bytes in any::<[u8; 32]>(),
        threshold in 2u8..=5,
        extra_shares in 0u8..=4,
    ) {
        let total = threshold + extra_shares;
        let key = RecoveryKey::from_secret(SymmetricKey::new(secret_bytes));
        let shares = recovery::split(&key, threshold, total).expect("valid threshold split");
        prop_assert_eq!(shares.len(), usize::from(total));

        // Encoded shares round-trip through Bech32m.
        let decoded_shares: Vec<_> = shares
            .iter()
            .map(|share| recovery::Share::decode(&share.encode()).expect("share decodes"))
            .collect();

        // Any k shares reconstruct the exact Recovery Key.
        let combined_first = recovery::combine(&decoded_shares[..usize::from(threshold)])
            .expect("k shares must reconstruct");
        prop_assert_eq!(combined_first.expose(), key.expose());

        let combined_last = recovery::combine(&decoded_shares[usize::from(total - threshold)..])
            .expect("last k shares must reconstruct");
        prop_assert_eq!(combined_last.expose(), key.expose());

        // Fewer than k shares must fail closed.
        prop_assert!(recovery::combine(&decoded_shares[..usize::from(threshold - 1)]).is_err());
    }

    #[test]
    fn merkle_log_inclusion_and_consistency_hold_for_arbitrary_entries(
        seed in any::<[u8; 32]>(),
        entries in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 1..24),
        old_selector in any::<proptest::sample::Index>(),
        leaf_selector in any::<proptest::sample::Index>(),
    ) {
        let signer = SigningKey::from_seed(&SymmetricKey::new(seed));
        let mut log = MerkleLog::new();
        let mut historical_sths = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            log.append(entry);
            historical_sths.push(log.sign(&signer, Timestamp::from_secs(1_700_000_000 + i as u64)));
        }

        let latest = log.sign(&signer, Timestamp::from_secs(1_700_000_999));
        let sth_bytes = latest.to_canonical();
        let decoded_sth = SignedTreeHead::from_canonical(&sth_bytes).expect("STH decodes");
        prop_assert_eq!(decoded_sth, latest);
        prop_assert!(decoded_sth.verify());

        let idx = leaf_selector.index(entries.len()) as u64;
        let proof = log.inclusion_proof(idx).expect("inclusion proof exists");
        prop_assert!(verify_inclusion(
            leaf_hash(&entries[usize::try_from(idx).unwrap()]),
            idx,
            latest.tree_size,
            &proof,
            latest.root,
        ));

        let old_idx = old_selector.index(historical_sths.len());
        let old_sth = historical_sths[old_idx];
        let consistency = log
            .consistency_proof(old_sth.tree_size)
            .expect("consistency proof exists");
        prop_assert!(verify_consistency(
            old_sth.tree_size,
            old_sth.root,
            latest.tree_size,
            latest.root,
            &consistency,
        ));

        // Verify WitnessCheckpoint canonical round-trip as well.
        let leaf_entry = WitnessCheckpoint::leaf_bytes(1, Digest::from_bytes(seed));
        let mut cp_log = MerkleLog::new();
        let cp_idx = cp_log.append(&leaf_entry);
        let cp_sth = cp_log.sign(&signer, Timestamp::from_secs(1_700_001_000));
        let checkpoint = WitnessCheckpoint {
            manifest_generation: 1,
            manifest_digest: Digest::from_bytes(seed),
            leaf_index: cp_idx,
            tree_head: cp_sth,
            inclusion_proof: cp_log.inclusion_proof(cp_idx).unwrap(),
            consistency_proof: Vec::new(),
        };
        let cp_decoded = WitnessCheckpoint::from_canonical(&checkpoint.to_canonical()).unwrap();
        prop_assert_eq!(cp_decoded.clone(), checkpoint);
        prop_assert!(cp_decoded.verify_for(1, Digest::from_bytes(seed), signer.verifying_key(), None));
    }
}
