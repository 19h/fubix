//! Every domain-separation label used by protocol v9, in one auditable place.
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
pub const ROOT_EXTRACT_SALT: &[u8] = b"drop-root-v9";
/// Catalog content-encryption root.
pub const CATALOG_AEAD: &[u8] = b"catalog-aead-v9";
/// Catalog locator-derivation root.
pub const CATALOG_LOCATOR: &[u8] = b"catalog-locator-v9";
/// Persona-derivation root.
pub const PERSONA_ROOT: &[u8] = b"persona-root-v9";
/// Device-grant wrapping root.
pub const DEVICE_ROOT: &[u8] = b"device-grants-v9";
/// Recovery-Key self-check root derivation.
pub const RECOVERY_CHECK_ROOT: &[u8] = b"recovery-check-v9";
/// Local verifier derived from the Recovery-Key self-check root.
pub const RECOVERY_CHECK_VALUE: &[u8] = b"fubix/recovery-check-value-v9";
/// Integrity commitment over a Shamir share envelope.
pub const RECOVERY_SHARE_ENVELOPE: &[u8] = b"fubix/recovery-share-envelope-v9";
/// Commitment proving reconstructed Shamir shares yield the intended root.
pub const RECOVERY_SHARE_COMMITMENT: &[u8] = b"fubix/recovery-share-commitment-v9";

// --- Catalog sharding (§11.2) — specified -----------------------------------

/// HMAC label for a catalog slot locator.
pub const CATALOG_SLOT: &[u8] = b"catalog-slot-v9";
/// HKDF label for a catalog slot key.
pub const CATALOG_SLOT_KEY: &[u8] = b"catalog-slot-key-v9";

// --- Identity (§12) — specified ---------------------------------------------

/// Per-Drop Persona seed derivation.
pub const DROP_PERSONA: &[u8] = b"drop-persona-v9";
/// Sigil seed derivation.
pub const DROP_SIGIL: &[u8] = b"drop-sigil-v9";

// --- Signatures (§13.1, §16.2) — specified ----------------------------------

/// Persona signature over a revision body.
pub const REVISION_SIGNATURE: &[u8] = b"drop-revision-v9";
/// Per-grant signature over a server request context.
pub const API_REQUEST_SIGNATURE: &[u8] = b"drop-api-request-v9";

// --- fubix-specific constructions -------------------------------------------

/// Symmetric AEAD subkey and commitment derivation.
pub const AEAD: &[u8] = b"fubix/aead-v9";
/// Short public-key fingerprint.
pub const KEY_FINGERPRINT: &[u8] = b"fubix/key-fingerprint-v9";

/// Per-Drop content root, from which content epoch keys descend.
pub const DROP_CONTENT_ROOT: &[u8] = b"fubix/drop-content-root-v9";
/// Content key for one epoch of one Drop.
pub const CONTENT_EPOCH_KEY: &[u8] = b"fubix/content-epoch-v9";
/// Per-object key for a revision body.
pub const REVISION_KEY: &[u8] = b"fubix/revision-key-v9";
/// Per-object key for an attachment body.
pub const ATTACHMENT_KEY: &[u8] = b"fubix/attachment-key-v9";
/// Per-object key for an encrypted catalog slot.
pub const CATALOG_OBJECT_KEY: &[u8] = b"fubix/catalog-object-key-v9";
/// Reserved per-object key domain for a transition envelope.
pub const HEAD_TRANSITION_KEY: &[u8] = b"fubix/head-transition-key-v9";
/// Reserved per-object key domain for an authorization proof.
pub const HEAD_AUTHORIZATION_KEY: &[u8] = b"fubix/head-authorization-key-v9";
/// Reserved per-object key domain for a Grant evidence envelope.
pub const GRANT_ENVELOPE_KEY: &[u8] = b"fubix/grant-envelope-key-v9";
/// Per-generation key for a Head object.
pub const HEAD_KEY: &[u8] = b"fubix/head-key-v9";
/// Stable per-Drop key for one independently authorized Head cell.
pub const HEAD_CELL_KEY: &[u8] = b"fubix/head-cell-key-v9";
/// Associated-data domain for an independently authorized Head cell.
pub const HEAD_CELL_AAD: &[u8] = b"fubix/head-cell-aad-v9";
/// Key for authenticating a Head cell to one signed aggregate manifest.
pub const HEAD_CELL_BINDING_KEY: &[u8] = b"fubix/head-cell-binding-key-v9";
/// Associated-data domain for a Head cell's aggregate-manifest binding.
pub const HEAD_CELL_BINDING_AAD: &[u8] = b"fubix/head-cell-binding-aad-v9";
/// Signature domain for the canonical aggregate Head manifest.
pub const HEAD_MANIFEST_SIGNATURE: &[u8] = b"fubix/head-manifest-signature-v9";
/// Digest domain for the complete signed aggregate Head manifest.
pub const HEAD_MANIFEST_HASH: &[u8] = b"fubix/head-manifest-hash-v9";
/// Hash of an immutable child-to-Head semantic transition certificate.
pub const HEAD_TRANSITION: &[u8] = b"fubix/head-transition-v9";
/// Stable commitment to a Head-authorization intent.
pub const HEAD_AUTHORIZATION_INTENT: &[u8] = b"fubix/head-authorization-intent-v9";
/// Operation-authorized signature over a complete Head transition proof.
pub const HEAD_AUTHORIZATION_SIGNATURE: &[u8] = b"fubix/head-authorization-signature-v9";
/// Hash of the single public, authoritative semantic envelope of a child.
pub const CHILD_SEMANTIC: &[u8] = b"fubix/child-semantic-v9";
/// Per-object key for a visibility event.
pub const VISIBILITY_KEY: &[u8] = b"fubix/visibility-key-v9";
/// Locator derivation for an independently addressed Drop object.
pub const OBJECT_LOCATOR: &[u8] = b"fubix/object-locator-v9";
/// Seed for a per-Drop or per-Grant server authorization key.
pub const API_KEY_SEED: &[u8] = b"fubix/api-key-v9";
/// Per-Shelf Catalog publication authority seed.
pub const CATALOG_AUTHORITY_SEED: &[u8] = b"fubix/catalog-authority-seed-v9";

/// Split-secret link key combination (§10.4).
pub const SPLIT_SECRET: &[u8] = b"fubix/split-secret-v9";
/// Capability serialization binding.
pub const CAPABILITY: &[u8] = b"fubix/capability-v9";
/// Recovery Key text-encoding checksum.
pub const RECOVERY_ENCODING: &[u8] = b"fubix/recovery-encoding-v9";

/// One-time invitation keypair derivation (§15.1).
pub const INVITATION_KEY_SEED: &[u8] = b"fubix/invitation-key-seed-v9";
/// Invitation self-signature proving possession of its advertised API key.
pub const INVITATION_SIGNATURE: &[u8] = b"fubix/invitation-signature-v9";
/// Commitment to the complete signed one-time Invitation.
pub const INVITATION_HASH: &[u8] = b"fubix/invitation-hash-v9";
/// Persistent one-use claim sharding for an Invitation identifier.
pub const INVITATION_CLAIM: &[u8] = b"fubix/invitation-claim-v9";
/// Fresh per-Drop API authority derived only after an offer reveals its scope.
pub const DELEGATE_API_SEED: &[u8] = b"fubix/delegate-api-seed-v9";
/// HPKE `info` string for a sealed Grant offer.
pub const GRANT_HPKE_INFO: &[u8] = b"fubix/grant-offer-v9";
/// Grantor signature over a canonical Grant offer.
pub const GRANT_OFFER_SIGNATURE: &[u8] = b"fubix/grant-offer-sig-v9";
/// Invitation-holder countersignature over an accepted Grant.
pub const GRANT_INVITATION_ACCEPTANCE_SIGNATURE: &[u8] =
    b"fubix/grant-invitation-acceptance-sig-v9";
/// Fresh scoped-API proof over an accepted Grant.
pub const GRANT_SCOPED_API_ACCEPTANCE_SIGNATURE: &[u8] =
    b"fubix/grant-scoped-api-acceptance-sig-v9";
/// Optional Audit Persona proof over an accepted Grant.
pub const GRANT_PERSONA_ACCEPTANCE_SIGNATURE: &[u8] = b"fubix/grant-persona-acceptance-sig-v9";
/// Signature over a visibility event.
pub const VISIBILITY_SIGNATURE: &[u8] = b"fubix/visibility-sig-v9";
/// Group-ambiguous Revision attestation key, derived from a content epoch key.
pub const REVISION_GROUP_ATTESTATION_KEY: &[u8] = b"fubix/revision-group-attest-key-v9";
/// Group-ambiguous Revision attestation digest.
pub const REVISION_GROUP_ATTESTATION_HASH: &[u8] = b"fubix/revision-group-attest-hash-v9";
/// Group-ambiguous Visibility attestation key, derived from a content epoch key.
pub const VISIBILITY_GROUP_ATTESTATION_KEY: &[u8] = b"fubix/visibility-group-attest-key-v9";
/// Group-ambiguous Visibility attestation digest.
pub const VISIBILITY_GROUP_ATTESTATION_HASH: &[u8] = b"fubix/visibility-group-attest-hash-v9";

/// Hash of the signed offer accepted by a delegate.
pub const GRANT_OFFER_HASH: &[u8] = b"fubix/grant-offer-hash-v9";
/// Hash of a Grant, used for delegation-chain parent references.
pub const GRANT_HASH: &[u8] = b"fubix/grant-hash-v9";
/// Commitment to the reader-visible Grant record list.
pub const GRANT_STATE: &[u8] = b"fubix/grant-state-v9";
/// Commitment to the service's canonical authority list.
pub const AUTHORITY_SET: &[u8] = b"fubix/authority-set-v9";
/// Hash of a padded request or response body.
pub const BODY_HASH: &[u8] = b"fubix/body-hash-v9";
/// Commitment to the complete target set of a multi-part purge.
pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v9";
/// Exact command binding for durable idempotency records.
pub const IDEMPOTENCY: &[u8] = b"fubix/idempotency-v9";
/// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v9";
/// Hash of the encrypted Head generation cell.
pub const HEAD_GENERATION: &[u8] = b"fubix/head-generation-v9";
/// Hash of the revision-selection logical Head cell.
pub const HEAD_SELECTION: &[u8] = b"fubix/head-selection-v9";
/// Hash of the visibility logical Head cell.
pub const HEAD_VISIBILITY: &[u8] = b"fubix/head-visibility-v9";
/// Hash of the encrypted Grant-state Head cell.
pub const HEAD_GRANTS: &[u8] = b"fubix/head-grants-v9";
/// Hash of the witness logical Head cell.
pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v9";
/// Hash of immutable Head policy and lifetime fields.
pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v9";
/// Hash of the encrypted content-epoch Head cell.
pub const HEAD_EPOCH: &[u8] = b"fubix/head-epoch-v9";
/// Hash of the encrypted effective-expiry Head cell.
pub const HEAD_EXPIRY: &[u8] = b"fubix/head-expiry-v9";
/// Stable commitment to a Grant's attribution and authority tuple.
pub const GRANT_RECORD: &[u8] = b"fubix/grant-record-v9";

/// Merkle leaf prefix for the consistency witness (RFC 9162 §2.1.1).
pub const WITNESS_LEAF: &[u8] = b"fubix/witness-leaf-v9";
/// Merkle interior-node prefix for the consistency witness.
pub const WITNESS_NODE: &[u8] = b"fubix/witness-node-v9";
/// Signature over a signed tree head.
pub const WITNESS_TREE_HEAD: &[u8] = b"fubix/witness-sth-v9";
/// Cross-signature authorizing a pinned witness-key rotation.
pub const WITNESS_KEY_ROTATION: &[u8] = b"fubix/witness-key-rotation-v9";

/// Server-side proof-of-work challenge seed derivation.
pub const POW_CHALLENGE: &[u8] = b"fubix/pow-challenge-v9";
/// One fixed-cost BLAKE3 admission-puzzle evaluation.
pub const POW_WORK: &[u8] = b"fubix/pow-work-v9";
/// Local device-state encryption key.
pub const DEVICE_STATE_KEY: &[u8] = b"fubix/device-state-v9";
/// Argon2id-wrapped Recovery Key passphrase binding.
pub const PASSPHRASE_WRAP: &[u8] = b"fubix/passphrase-wrap-v9";
/// Associated-data domain for exported Shelf ciphertext.
pub const SHELF_EXPORT_AAD: &[u8] = b"fubix/shelf-export-aad-v9";
/// Associated-data domain for encrypted local journal entries.
pub const LOCAL_JOURNAL_AAD: &[u8] = b"fubix/local-journal-aad-v9";
/// Checksum domain for CLI transfer envelopes.
pub const CLI_ENVELOPE_HASH: &[u8] = b"fubix/cli-envelope-hash-v9";
/// Associated-data domain for an encrypted Recovery-Key file.
pub const RECOVERY_KEYFILE_AAD: &[u8] = b"fubix/recovery-keyfile-aad-v9";

#[cfg(test)]
mod tests {
    const ALL: &[&[u8]] = &[
        super::ROOT_EXTRACT_SALT,
        super::CATALOG_AEAD,
        super::CATALOG_LOCATOR,
        super::PERSONA_ROOT,
        super::DEVICE_ROOT,
        super::RECOVERY_CHECK_ROOT,
        super::RECOVERY_CHECK_VALUE,
        super::RECOVERY_SHARE_ENVELOPE,
        super::RECOVERY_SHARE_COMMITMENT,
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
        super::ATTACHMENT_KEY,
        super::CATALOG_OBJECT_KEY,
        super::HEAD_TRANSITION_KEY,
        super::HEAD_AUTHORIZATION_KEY,
        super::GRANT_ENVELOPE_KEY,
        super::HEAD_KEY,
        super::HEAD_CELL_KEY,
        super::HEAD_CELL_AAD,
        super::HEAD_CELL_BINDING_KEY,
        super::HEAD_CELL_BINDING_AAD,
        super::HEAD_MANIFEST_SIGNATURE,
        super::HEAD_MANIFEST_HASH,
        super::HEAD_TRANSITION,
        super::HEAD_AUTHORIZATION_INTENT,
        super::HEAD_AUTHORIZATION_SIGNATURE,
        super::CHILD_SEMANTIC,
        super::VISIBILITY_KEY,
        super::OBJECT_LOCATOR,
        super::API_KEY_SEED,
        super::CATALOG_AUTHORITY_SEED,
        super::SPLIT_SECRET,
        super::CAPABILITY,
        super::RECOVERY_ENCODING,
        super::INVITATION_KEY_SEED,
        super::INVITATION_SIGNATURE,
        super::INVITATION_HASH,
        super::INVITATION_CLAIM,
        super::DELEGATE_API_SEED,
        super::GRANT_HPKE_INFO,
        super::GRANT_OFFER_SIGNATURE,
        super::GRANT_INVITATION_ACCEPTANCE_SIGNATURE,
        super::GRANT_SCOPED_API_ACCEPTANCE_SIGNATURE,
        super::GRANT_PERSONA_ACCEPTANCE_SIGNATURE,
        super::VISIBILITY_SIGNATURE,
        super::REVISION_GROUP_ATTESTATION_KEY,
        super::REVISION_GROUP_ATTESTATION_HASH,
        super::VISIBILITY_GROUP_ATTESTATION_KEY,
        super::VISIBILITY_GROUP_ATTESTATION_HASH,
        super::GRANT_OFFER_HASH,
        super::GRANT_HASH,
        super::GRANT_STATE,
        super::AUTHORITY_SET,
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
        super::SHELF_EXPORT_AAD,
        super::LOCAL_JOURNAL_AAD,
        super::CLI_ENVELOPE_HASH,
        super::RECOVERY_KEYFILE_AAD,
    ];

    /// The label set must contain no duplicates: two purposes sharing a label
    /// would silently reintroduce the cross-protocol confusion labels prevent.
    #[test]
    fn every_label_is_unique() {
        let mut sorted: Vec<&[u8]> = ALL.to_vec();
        sorted.sort_unstable();
        let count = sorted.len();
        sorted.dedup();
        assert_eq!(sorted.len(), count, "duplicate domain-separation label");
    }

    #[test]
    fn every_label_is_version_suffixed() {
        for label in ALL {
            assert!(
                label.ends_with(b"-v9"),
                "labels must carry an explicit protocol version"
            );
        }
    }
}
