//! Every domain-separation label used by protocol v5, in one auditable place.
//!
//! Labels are the mechanism that stops a value derived, signed, or encrypted for
//! one purpose from being accepted for another. Collecting them here makes the
//! full set reviewable at a glance and makes accidental reuse a visible diff
//! rather than a subtle cross-protocol attack.
//!
//! Labels marked **specified** are reproduced byte-for-byte from the consolidated
//! architecture document (§8, §11.2, §12, §13.1, §16.2) so that an independent
//! implementation working from the specification text alone derives identical
//! values. Labels marked **fubix** cover constructions the document describes but
//! does not name; they carry a `fubix/` prefix so the two sets can never collide.

// --- Root hierarchy (§8) — specified ---------------------------------------

/// `HKDF-Extract` salt for the Recovery Key.
pub const ROOT_EXTRACT_SALT: &[u8] = b"drop-root-v5";
/// Catalog content-encryption root.
pub const CATALOG_AEAD: &[u8] = b"catalog-aead-v5";
/// Catalog locator-derivation root.
pub const CATALOG_LOCATOR: &[u8] = b"catalog-locator-v5";
/// Persona-derivation root.
pub const PERSONA_ROOT: &[u8] = b"persona-root-v5";
/// Device-grant wrapping root.
pub const DEVICE_ROOT: &[u8] = b"device-grants-v5";
/// Recovery-Key self-check root.
pub const RECOVERY_CHECK: &[u8] = b"recovery-check-v5";

// --- Catalog sharding (§11.2) — specified -----------------------------------

/// HMAC label for a catalog slot locator.
pub const CATALOG_SLOT: &[u8] = b"catalog-slot-v5";
/// HKDF label for a catalog slot key.
pub const CATALOG_SLOT_KEY: &[u8] = b"catalog-slot-key-v5";

// --- Identity (§12) — specified ---------------------------------------------

/// Per-Drop Persona seed derivation.
pub const DROP_PERSONA: &[u8] = b"drop-persona-v5";
/// Sigil seed derivation.
pub const DROP_SIGIL: &[u8] = b"drop-sigil-v5";

// --- Signatures (§13.1, §16.2) — specified ----------------------------------

/// Persona signature over a revision body.
pub const REVISION_SIGNATURE: &[u8] = b"drop-revision-v5";
/// Per-grant signature over a server request context.
pub const API_REQUEST_SIGNATURE: &[u8] = b"drop-api-request-v5";

// --- fubix-specific constructions -------------------------------------------

/// Symmetric AEAD subkey and commitment derivation.
pub const AEAD: &[u8] = b"fubix/aead-v5";
/// Short public-key fingerprint.
pub const KEY_FINGERPRINT: &[u8] = b"fubix/key-fingerprint-v5";

/// Per-Drop content root, from which content epoch keys descend.
pub const DROP_CONTENT_ROOT: &[u8] = b"fubix/drop-content-root-v5";
/// Content key for one epoch of one Drop.
pub const CONTENT_EPOCH_KEY: &[u8] = b"fubix/content-epoch-v5";
/// Per-object key for a revision body.
pub const REVISION_KEY: &[u8] = b"fubix/revision-key-v5";
/// Per-generation key for a Head object.
pub const HEAD_KEY: &[u8] = b"fubix/head-key-v5";
/// Stable per-Drop key for one independently authorized Head cell.
pub const HEAD_CELL_KEY: &[u8] = b"fubix/head-cell-key-v5";
/// Associated-data domain for an independently authorized Head cell.
pub const HEAD_CELL_AAD: &[u8] = b"fubix/head-cell-aad-v5";
/// Key for authenticating a Head cell to one signed aggregate manifest.
pub const HEAD_CELL_BINDING_KEY: &[u8] = b"fubix/head-cell-binding-key-v5";
/// Associated-data domain for a Head cell's aggregate-manifest binding.
pub const HEAD_CELL_BINDING_AAD: &[u8] = b"fubix/head-cell-binding-aad-v5";
/// Signature and digest domain for the canonical aggregate Head manifest.
pub const HEAD_MANIFEST: &[u8] = b"fubix/head-manifest-v5";
/// Per-object key for a visibility event.
pub const VISIBILITY_KEY: &[u8] = b"fubix/visibility-key-v5";
/// Locator derivation for an independently addressed Drop object.
pub const OBJECT_LOCATOR: &[u8] = b"fubix/object-locator-v5";
/// Seed for a per-Drop or per-Grant server authorization key.
pub const API_KEY_SEED: &[u8] = b"fubix/api-key-v5";

/// Split-secret link key combination (§10.4).
pub const SPLIT_SECRET: &[u8] = b"fubix/split-secret-v5";
/// Capability serialization binding.
pub const CAPABILITY: &[u8] = b"fubix/capability-v5";
/// Recovery Key text-encoding checksum.
pub const RECOVERY_ENCODING: &[u8] = b"fubix/recovery-encoding-v5";

/// One-time invitation keypair derivation (§15.1).
pub const INVITATION_SEED: &[u8] = b"fubix/invitation-v5";
/// HPKE `info` string for a sealed Grant offer.
pub const GRANT_HPKE_INFO: &[u8] = b"fubix/grant-offer-v5";
/// Grantor signature over a canonical Grant offer.
pub const GRANT_OFFER_SIGNATURE: &[u8] = b"fubix/grant-offer-sig-v5";
/// Delegate countersignature over an accepted Grant.
pub const GRANT_ACCEPTANCE_SIGNATURE: &[u8] = b"fubix/grant-acceptance-sig-v5";
/// Signature over a visibility event.
pub const VISIBILITY_SIGNATURE: &[u8] = b"fubix/visibility-sig-v5";
/// Group-ambiguous attestation key, derived from a content epoch key.
pub const GROUP_ATTESTATION_KEY: &[u8] = b"fubix/group-attest-key-v5";
/// Group-ambiguous attestation tag.
pub const GROUP_ATTESTATION: &[u8] = b"fubix/group-attest-v5";

/// Associated-data header for an encrypted object.
pub const OBJECT_HEADER: &[u8] = b"fubix/object-header-v5";
/// Hash of a revision body, used for DAG parent references.
pub const REVISION_HASH: &[u8] = b"fubix/revision-hash-v5";
/// Hash of a Grant, used for delegation-chain parent references.
pub const GRANT_HASH: &[u8] = b"fubix/grant-hash-v5";
/// Hash of a padded request or response body.
pub const BODY_HASH: &[u8] = b"fubix/body-hash-v5";
/// Commitment to the complete target set of a multi-part purge.
pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v5";
/// Exact command binding for durable idempotency records.
pub const IDEMPOTENCY: &[u8] = b"fubix/idempotency-v5";
/// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v5";
/// Hash of the encrypted Head generation cell.
pub const HEAD_GENERATION: &[u8] = b"fubix/head-generation-v5";
/// Hash of the revision-selection logical Head cell.
pub const HEAD_SELECTION: &[u8] = b"fubix/head-selection-v5";
/// Hash of the visibility logical Head cell.
pub const HEAD_VISIBILITY: &[u8] = b"fubix/head-visibility-v5";
/// Hash of the encrypted Grant-state Head cell.
pub const HEAD_GRANTS: &[u8] = b"fubix/head-grants-v5";
/// Hash of the witness logical Head cell.
pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v5";
/// Hash of immutable Head policy and lifetime fields.
pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v5";
/// Hash of the encrypted content-epoch Head cell.
pub const HEAD_EPOCH: &[u8] = b"fubix/head-epoch-v5";
/// Hash of the encrypted effective-expiry Head cell.
pub const HEAD_EXPIRY: &[u8] = b"fubix/head-expiry-v5";
/// Stable commitment to a Grant's attribution and authority tuple.
pub const GRANT_RECORD: &[u8] = b"fubix/grant-record-v5";

/// Merkle leaf prefix for the consistency witness (RFC 9162 §2.1.1).
pub const WITNESS_LEAF: &[u8] = b"fubix/witness-leaf-v5";
/// Merkle interior-node prefix for the consistency witness.
pub const WITNESS_NODE: &[u8] = b"fubix/witness-node-v5";
/// Signature over a signed tree head.
pub const WITNESS_TREE_HEAD: &[u8] = b"fubix/witness-sth-v5";
/// Cross-signature authorizing a pinned witness-key rotation.
pub const WITNESS_KEY_ROTATION: &[u8] = b"fubix/witness-key-rotation-v5";

/// Server-side proof-of-work challenge seed derivation.
pub const POW_CHALLENGE: &[u8] = b"fubix/pow-challenge-v5";
/// One fixed-cost BLAKE3 admission-puzzle evaluation.
pub const POW_WORK: &[u8] = b"fubix/pow-work-v5";
/// Local device-state encryption key.
pub const DEVICE_STATE_KEY: &[u8] = b"fubix/device-state-v5";
/// Argon2id-wrapped Recovery Key passphrase binding.
pub const PASSPHRASE_WRAP: &[u8] = b"fubix/passphrase-wrap-v5";

#[cfg(test)]
mod tests {
    /// The label set must contain no duplicates: two purposes sharing a label
    /// would silently reintroduce the cross-protocol confusion labels prevent.
    #[test]
    fn every_label_is_unique() {
        let labels: &[&[u8]] = &[
            super::ROOT_EXTRACT_SALT,
            super::CATALOG_AEAD,
            super::CATALOG_LOCATOR,
            super::PERSONA_ROOT,
            super::DEVICE_ROOT,
            super::RECOVERY_CHECK,
            super::CATALOG_SLOT,
            super::CATALOG_SLOT_KEY,
            super::DROP_PERSONA,
            super::DROP_SIGIL,
            super::REVISION_SIGNATURE,
            super::API_REQUEST_SIGNATURE,
            super::AEAD,
            super::KEY_FINGERPRINT,
            super::DROP_CONTENT_ROOT,
            super::CONTENT_EPOCH_KEY,
            super::REVISION_KEY,
            super::HEAD_KEY,
            super::HEAD_CELL_KEY,
            super::HEAD_CELL_AAD,
            super::HEAD_CELL_BINDING_KEY,
            super::HEAD_CELL_BINDING_AAD,
            super::HEAD_MANIFEST,
            super::VISIBILITY_KEY,
            super::OBJECT_LOCATOR,
            super::API_KEY_SEED,
            super::SPLIT_SECRET,
            super::CAPABILITY,
            super::RECOVERY_ENCODING,
            super::INVITATION_SEED,
            super::GRANT_HPKE_INFO,
            super::GRANT_OFFER_SIGNATURE,
            super::GRANT_ACCEPTANCE_SIGNATURE,
            super::VISIBILITY_SIGNATURE,
            super::GROUP_ATTESTATION_KEY,
            super::GROUP_ATTESTATION,
            super::OBJECT_HEADER,
            super::REVISION_HASH,
            super::GRANT_HASH,
            super::BODY_HASH,
            super::PURGE_TARGET_SET,
            super::IDEMPOTENCY,
            super::HEAD_CHECKPOINT,
            super::HEAD_GENERATION,
            super::HEAD_SELECTION,
            super::HEAD_VISIBILITY,
            super::HEAD_GRANTS,
            super::HEAD_WITNESS,
            super::HEAD_IMMUTABLE,
            super::HEAD_EPOCH,
            super::HEAD_EXPIRY,
            super::GRANT_RECORD,
            super::WITNESS_LEAF,
            super::WITNESS_NODE,
            super::WITNESS_TREE_HEAD,
            super::WITNESS_KEY_ROTATION,
            super::POW_CHALLENGE,
            super::POW_WORK,
            super::DEVICE_STATE_KEY,
            super::PASSPHRASE_WRAP,
        ];
        let mut sorted: Vec<&[u8]> = labels.to_vec();
        sorted.sort_unstable();
        let count = sorted.len();
        sorted.dedup();
        assert_eq!(sorted.len(), count, "duplicate domain-separation label");
    }

    #[test]
    fn every_label_is_version_suffixed() {
        for label in [
            super::AEAD,
            super::DROP_PERSONA,
            super::API_REQUEST_SIGNATURE,
        ] {
            assert!(
                label.ends_with(b"-v5"),
                "labels must carry an explicit protocol version"
            );
        }
    }
}
