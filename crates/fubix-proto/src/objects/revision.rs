//! Immutable revision objects and the three attribution modes (§13.1, §14).
//!
//! # Revisions are objects, not array entries
//!
//! §6.2.4 documents the failure this design exists to prevent: a revision history
//! held as a mutable array inside one replaceable ciphertext lets any holder of
//! the mutation capability remove revisions, rewrite bodies, change timestamps,
//! reorder entries, replace authorship, and fabricate arbitrary prior history —
//! silently, and without breaking anything a reader can check.
//!
//! Here each revision is an independently addressed, independently encrypted,
//! write-once object that names its parents by hash. Rewriting one changes its
//! hash, which breaks every child that references it. Removing one breaks the
//! chain. Neither is preventable by a client — the server can still withhold —
//! but both become *detectable*, which is the achievable property (§6.2 of the
//! first report, corrected by §5.2.3).
//!
//! # Attribution is a mode, not a default
//!
//! §5.2.2 rejects the idea that one construction can serve every attribution
//! need, and §14.3 insists that server authorization and authorship are different
//! claims. The three modes here are mutually exclusive and named for what they
//! actually prove:
//!
//! | Mode | Construction | What a third party can conclude |
//! |---|---|---|
//! | [`AttributionMode::Audit`] | Ed25519 over the canonical body | This Persona authored this text. Transferable, permanent evidence. |
//! | [`AttributionMode::GroupAmbiguous`] | Keyed BLAKE3 under the epoch key | *Some* holder of the read key produced this. Nothing about which one. |
//! | [`AttributionMode::Unattributed`] | No tag at all | Nothing. |
//!
//! There is deliberately no fourth mode claiming deniable *per-editor*
//! attribution. §14.2 requires a formally analysed pairwise or group protocol for
//! that, and shipping a shared-key MAC under that name — which is what the
//! reviewed report proposed — would let every reader forge every editor while the
//! interface promised otherwise.

use core::fmt;

use subtle::ConstantTimeEq as _;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, SymmetricKey, VerifyingKey, hash, kdf};
use crate::ids::{DropScope, GrantId, Locator, RevisionId};
use crate::labels;
use crate::suite::Version;
use crate::time::Timestamp;

/// Largest number of parents one revision may name.
pub const MAX_PARENTS: usize = super::head::MAX_HEADS;
/// Largest number of attachments one revision may name.
pub const MAX_ATTACHMENTS: usize = 64;
/// Largest revision payload, before compression and padding.
pub const MAX_PAYLOAD_LEN: usize = 4 << 20;

/// Whether a revision carries a full snapshot or a patch against its parent.
///
/// §13.6: storing `r` snapshots of size `m` costs `O(rm)`; patches with periodic
/// checkpoints cost `O(m0 + sum of patches + checkpoints)`. Checkpoints are
/// created after a bounded patch count or once cumulative patch size exceeds a
/// configured fraction of the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PayloadKind {
    /// The complete content at this revision.
    Snapshot = 1,
    /// A difference against the single parent.
    Patch = 2,
}

impl PayloadKind {
    const fn code(self) -> u64 {
        self as u64
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Snapshot),
            2 => Some(Self::Patch),
            _ => None,
        }
    }
}

/// A reference to an attachment object stored separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttachmentRef {
    /// BLAKE3 digest of the attachment plaintext; also its address input.
    pub digest: Digest,
    /// Plaintext length, so a client can refuse before downloading.
    pub len: u64,
}

impl Encode for AttachmentRef {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.digest.encode(map.key(1));
        map.key(2).uint(self.len);
        map.finish();
    }
}

impl Decode for AttachmentRef {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let digest = Digest::decode(map.key(1)?)?;
        let len = map.key(2)?.uint()?;
        map.end()?;
        Ok(Self { digest, len })
    }
}

/// The signed body of a revision, exactly as §13.1 specifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionBody {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// This revision's identifier, which also derives its address.
    pub revision_id: RevisionId,
    /// Hashes of the parent revisions: none for the first, one for an ordinary
    /// edit, two or more for a merge.
    pub parents: Vec<Digest>,
    /// The content epoch whose key seals this revision.
    pub key_epoch: u32,
    /// Selection lineage reconstructed from the authoritative public envelope.
    pub selection_lineage: u64,
    /// The Grant under whose authority this revision was written.
    pub grant_id: GrantId,
    /// Opaque Drop scope, preventing cross-Drop replay of an attributed body.
    pub scope: DropScope,
    /// Stable commitment to the exact Grant/Persona/rights tuple used to write.
    pub grant_commitment: Digest,
    /// Signed Head manifest that was current when this child was authorized.
    pub parent_manifest: Digest,
    /// Generation of that parent Head state.
    pub parent_generation: u64,
    /// The author's per-Drop Persona public key.
    ///
    /// §6.2.8 records why this field must exist: the reviewed prototype stored a
    /// Sigil string and a signature but no key and no authenticated mapping from
    /// Sigil to key, so the signature was structurally unverifiable by the very
    /// audience it was for. Carrying the key makes verification possible from the
    /// read capability alone.
    pub persona: VerifyingKey,
    /// Version of the alias rendering, so a Sigil change is explicit.
    pub alias_version: u16,
    /// The author's own clock.
    ///
    /// Untrusted by construction (`A-08`). It is forgeable by the author, which
    /// is a feature for deniability and a defect for audit; the interface must
    /// label it as client-asserted rather than presenting it as a fact.
    pub client_time: Timestamp,
    /// Whether the payload is a snapshot or a patch.
    pub payload_kind: PayloadKind,
    /// The canonical encoding of a [`super::Document`], or a patch against the parent.
    pub payload: Vec<u8>,
    /// Attachments this revision references.
    pub attachments: Vec<AttachmentRef>,
}

impl RevisionBody {
    /// Whether this revision is the root of the DAG.
    pub fn is_initial(&self) -> bool {
        self.parents.is_empty()
    }

    /// Whether this revision merges concurrent heads.
    pub fn is_merge(&self) -> bool {
        self.parents.len() > 1
    }

    /// Checks the structural invariants that the DAG relies on.
    pub fn validate(&self) -> Result<(), RevisionError> {
        if self.parent_generation == 0 || self.parent_manifest == Digest::default() {
            return Err(RevisionError::WrongHeadContext);
        }
        if self.parents.len() > MAX_PARENTS {
            return Err(RevisionError::TooManyParents);
        }
        if self.attachments.len() > MAX_ATTACHMENTS {
            return Err(RevisionError::TooManyAttachments);
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(RevisionError::PayloadTooLarge);
        }
        // Parents are a set, in canonical order: a repeated or unordered parent
        // list would give one logical revision several distinct encodings and
        // therefore several distinct hashes.
        if self.parents.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(RevisionError::UnorderedParents);
        }
        if self
            .attachments
            .windows(2)
            .any(|pair| pair[0].digest >= pair[1].digest)
        {
            return Err(RevisionError::UnorderedAttachments);
        }
        // A patch needs exactly one parent to be a patch *against*.
        if self.payload_kind == PayloadKind::Patch && self.parents.len() != 1 {
            return Err(RevisionError::PatchWithoutSingleParent);
        }
        Ok(())
    }
}

impl Encode for RevisionBody {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(15);
        self.version.encode(map.key(1));
        self.revision_id.encode(map.key(2));
        {
            let mut list = map.key(3).array(self.parents.len());
            for parent in &self.parents {
                parent.encode(list.item());
            }
            list.finish();
        }
        map.key(4).uint(u64::from(self.key_epoch));
        self.grant_id.encode(map.key(5));
        self.scope.encode(map.key(6));
        self.grant_commitment.encode(map.key(7));
        self.parent_manifest.encode(map.key(8));
        map.key(9).uint(self.parent_generation);
        self.persona.encode(map.key(10));
        map.key(11).uint(u64::from(self.alias_version));
        self.client_time.encode(map.key(12));
        {
            let mut inner = map.key(13).map(2);
            inner.key(1).uint(self.payload_kind.code());
            inner.key(2).bytes(&self.payload);
            inner.finish();
        }
        {
            let mut list = map.key(14).array(self.attachments.len());
            for attachment in &self.attachments {
                attachment.encode(list.item());
            }
            list.finish();
        }
        map.key(15).uint(self.selection_lineage);
        map.finish();
    }
}

impl Decode for RevisionBody {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let revision_id = RevisionId::decode(map.key(2)?)?;
        let parents = map.key(3)?.array(MAX_PARENTS)?.collect(Digest::decode)?;
        let key_epoch = map.key(4)?.u32()?;
        let grant_id = GrantId::decode(map.key(5)?)?;
        let scope = DropScope::decode(map.key(6)?)?;
        let grant_commitment = Digest::decode(map.key(7)?)?;
        let parent_manifest = Digest::decode(map.key(8)?)?;
        let parent_generation = map.key(9)?.uint()?;
        let persona = VerifyingKey::decode(map.key(10)?)?;
        let alias_version = map.key(11)?.u16()?;
        let client_time = Timestamp::decode(map.key(12)?)?;
        let (payload_kind, payload) = {
            let mut inner = map.key(13)?.map()?;
            let code = inner.key(1)?.uint()?;
            let kind = PayloadKind::from_code(code)
                .ok_or(codec::CodecError::Invalid("unknown revision payload kind"))?;
            let payload = inner.key(2)?.bytes_max(MAX_PAYLOAD_LEN)?.to_vec();
            inner.end()?;
            (kind, payload)
        };
        let attachments = map
            .key(14)?
            .array(MAX_ATTACHMENTS)?
            .collect(AttachmentRef::decode)?;
        let selection_lineage = map.key(15)?.uint()?;
        map.end()?;

        let body = Self {
            version,
            revision_id,
            parents,
            key_epoch,
            selection_lineage,
            grant_id,
            scope,
            grant_commitment,
            parent_manifest,
            parent_generation,
            persona,
            alias_version,
            client_time,
            payload_kind,
            payload,
            attachments,
        };
        body.validate()
            .map_err(|_| codec::CodecError::Invalid("revision body is not canonical"))?;
        Ok(body)
    }
}

/// How a revision claims authorship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum AttributionMode {
    /// Per-Drop Persona signatures. Transferable pseudonymous evidence.
    ///
    /// The default, because it is the mode that can actually be implemented and
    /// verified today (§5.2.2, §24.3).
    #[default]
    Audit = 1,
    /// A shared-key tag proving only that an authorised reader produced the event.
    ///
    /// Every reader can forge every tag. That is the point, and the interface must
    /// say so rather than rendering per-editor Sigils from it.
    GroupAmbiguous = 2,
    /// No attribution claim at all.
    Unattributed = 3,
}

impl AttributionMode {
    /// The wire code point.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parses a wire code point.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::Audit),
            2 => Some(Self::GroupAmbiguous),
            3 => Some(Self::Unattributed),
            _ => None,
        }
    }

    /// What a third party can conclude from a revision in this mode.
    pub const fn evidentiary_meaning(self) -> &'static str {
        match self {
            Self::Audit => {
                "content carries transferable Persona authorship; the storage service also sees the per-Drop Grant/API publisher"
            }
            Self::GroupAmbiguous => {
                "content proves only that some read-key holder produced it, and the content tag can be forged by any such holder; the storage service still sees the per-Drop Grant/API publisher"
            }
            Self::Unattributed => {
                "content makes no authorship claim; the storage service still sees the per-Drop Grant/API publisher"
            }
        }
    }

    /// Whether revisions in this mode carry externally verifiable evidence.
    pub const fn is_transferable(self) -> bool {
        matches!(self, Self::Audit)
    }
}

impl fmt::Display for AttributionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Audit => "audit-content",
            Self::GroupAmbiguous => "group-content-ambiguous",
            Self::Unattributed => "content-unattributed",
        })
    }
}

/// The authorship claim attached to a revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attestation {
    /// Audit mode: an Ed25519 signature by the author's Persona.
    PersonaSignature(crate::crypto::Signature),
    /// Group-ambiguous mode: a keyed tag under the content epoch key.
    GroupTag([u8; 32]),
    /// No claim.
    None,
}

impl Attestation {
    /// The mode this attestation belongs to.
    pub const fn mode(&self) -> AttributionMode {
        match self {
            Self::PersonaSignature(_) => AttributionMode::Audit,
            Self::GroupTag(_) => AttributionMode::GroupAmbiguous,
            Self::None => AttributionMode::Unattributed,
        }
    }

    const fn tag(&self) -> u64 {
        match self {
            Self::PersonaSignature(_) => 1,
            Self::GroupTag(_) => 2,
            Self::None => 3,
        }
    }
}

impl Encode for Attestation {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.tag());
        let value = map.key(2);
        match self {
            Self::PersonaSignature(signature) => signature.encode(value),
            Self::GroupTag(tag) => value.bytes(tag),
            Self::None => value.bytes(&[]),
        }
        map.finish();
    }
}

impl Decode for Attestation {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let attestation = match tag {
            1 => Self::PersonaSignature(crate::crypto::Signature::decode(value)?),
            2 => Self::GroupTag(value.byte_array::<32>()?),
            3 => {
                if value.bytes()?.is_empty() {
                    Self::None
                } else {
                    return Err(codec::CodecError::Invalid(
                        "unattributed revision carries a tag",
                    ));
                }
            }
            _ => return Err(codec::CodecError::Invalid("unknown attestation kind")),
        };
        map.end()?;
        Ok(attestation)
    }
}

/// A complete, immutable revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The signed body.
    pub body: RevisionBody,
    /// The authorship claim.
    pub attestation: Attestation,
}

impl Revision {
    /// Signs `body` in audit mode.
    pub fn sign(body: RevisionBody, persona: &crate::crypto::SigningKey) -> Self {
        let signature = persona.sign(labels::REVISION_SIGNATURE, &body.to_canonical());
        Self {
            body,
            attestation: Attestation::PersonaSignature(signature),
        }
    }

    /// Tags `body` in group-ambiguous mode under the content epoch key.
    pub fn tag_group(body: RevisionBody, epoch_key: &SymmetricKey) -> Self {
        let tag = group_tag(&body, epoch_key);
        Self {
            body,
            attestation: Attestation::GroupTag(tag),
        }
    }

    /// Produces an unattributed revision.
    pub fn unattributed(body: RevisionBody) -> Self {
        Self {
            body,
            attestation: Attestation::None,
        }
    }

    /// The public semantic digest by which parents and Head transitions refer
    /// to this revision. The transition separately commits to the complete
    /// sealed object, including content and attestation.
    pub fn hash(&self) -> Digest {
        let Ok(semantic) = super::ChildSemantic::revision(
            self.body.revision_id,
            &self.body.parents,
            self.body.key_epoch,
            self.body.selection_lineage,
        ) else {
            return Digest::default();
        };
        super::ChildContext {
            anchor: Locator::from_bytes([0; 32]),
            scope: self.body.scope,
            head_manifest: self.body.parent_manifest,
            head_generation: self.body.parent_generation,
            grant_id: self.body.grant_id,
            grant_commitment: self.body.grant_commitment,
            semantic: Some(semantic),
        }
        .semantic_digest(self.body.version, super::ObjectKind::Revision)
        .unwrap_or_default()
    }

    /// Verifies the attestation against the declared mode.
    ///
    /// A mode mismatch is an error rather than a downgrade: accepting a
    /// group tag where a signature was required is exactly the confusion §14
    /// forbids.
    pub fn verify(
        &self,
        expected: AttributionMode,
        epoch_key: Option<&SymmetricKey>,
    ) -> Result<(), RevisionError> {
        if self.attestation.mode() != expected {
            return Err(RevisionError::AttributionMismatch {
                expected,
                found: self.attestation.mode(),
            });
        }
        match &self.attestation {
            Attestation::PersonaSignature(signature) => self
                .body
                .persona
                .verify(
                    labels::REVISION_SIGNATURE,
                    &self.body.to_canonical(),
                    signature,
                )
                .map_err(|_| RevisionError::BadSignature),
            Attestation::GroupTag(tag) => {
                let key = epoch_key.ok_or(RevisionError::MissingEpochKey)?;
                let expected_tag = group_tag(&self.body, key);
                // Constant-time comparison: a tag check that leaks a prefix match
                // is a forgery oracle.
                if bool::from(tag.ct_eq(&expected_tag)) {
                    Ok(())
                } else {
                    Err(RevisionError::BadSignature)
                }
            }
            Attestation::None => Ok(()),
        }
    }

    /// Verifies attribution against the authenticated Grant state of the Drop.
    pub fn verify_authorized(
        &self,
        expected: AttributionMode,
        epoch_key: Option<&SymmetricKey>,
        scope: DropScope,
        grants: &[super::GrantRecord],
    ) -> Result<(), RevisionError> {
        self.verify(expected, epoch_key)?;
        if self.body.scope != scope || self.body.parent_generation == 0 {
            return Err(RevisionError::WrongHeadContext);
        }
        let grant = grants
            .iter()
            .find(|grant| {
                grant.grant_id == self.body.grant_id
                    && grant.attribution_commitment() == self.body.grant_commitment
            })
            .ok_or(RevisionError::UnknownGrant)?;
        let persona_matches =
            expected != AttributionMode::Audit || grant.delegate_persona == Some(self.body.persona);
        if !persona_matches || !grant.rights.contains(crate::rights::Rights::APPEND) {
            return Err(RevisionError::GrantAttributionMismatch);
        }
        Ok(())
    }
}

fn group_tag(body: &RevisionBody, epoch_key: &SymmetricKey) -> [u8; 32] {
    let key = kdf::derive::<32>(epoch_key, &[labels::REVISION_GROUP_ATTESTATION_KEY]);
    hash::tagged(
        labels::REVISION_GROUP_ATTESTATION_HASH,
        &[key.expose_slice(), &body.to_canonical()],
    )
    .to_bytes()
}

impl Encode for Revision {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.body.encode(map.key(1));
        self.attestation.encode(map.key(2));
        map.finish();
    }
}

impl Decode for Revision {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let body = RevisionBody::decode(map.key(1)?)?;
        let attestation = Attestation::decode(map.key(2)?)?;
        map.end()?;
        Ok(Self { body, attestation })
    }
}

/// Public semantic fields reconstructed from the authenticated object header.
pub(crate) struct RevisionSemanticFields {
    pub(crate) version: Version,
    pub(crate) revision_id: RevisionId,
    pub(crate) parents: Vec<Digest>,
    pub(crate) key_epoch: u32,
    pub(crate) selection_lineage: u64,
    pub(crate) grant_id: GrantId,
    pub(crate) scope: DropScope,
    pub(crate) grant_commitment: Digest,
    pub(crate) parent_manifest: Digest,
    pub(crate) parent_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RevisionPrivate {
    persona: VerifyingKey,
    alias_version: u16,
    client_time: Timestamp,
    payload_kind: PayloadKind,
    payload: Vec<u8>,
    attachments: Vec<AttachmentRef>,
    attestation: Attestation,
}

impl Encode for RevisionPrivate {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(7);
        self.persona.encode(map.key(1));
        map.key(2).uint(u64::from(self.alias_version));
        self.client_time.encode(map.key(3));
        map.key(4).uint(self.payload_kind.code());
        map.key(5).bytes(&self.payload);
        let mut attachments = map.key(6).array(self.attachments.len());
        for attachment in &self.attachments {
            attachment.encode(attachments.item());
        }
        attachments.finish();
        self.attestation.encode(map.key(7));
        map.finish();
    }
}

impl Decode for RevisionPrivate {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let persona = VerifyingKey::decode(map.key(1)?)?;
        let alias_version = map.key(2)?.u16()?;
        let client_time = Timestamp::decode(map.key(3)?)?;
        let payload_kind = PayloadKind::from_code(map.key(4)?.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown revision payload kind"))?;
        let payload = map.key(5)?.bytes_max(MAX_PAYLOAD_LEN)?.to_vec();
        let attachments = map
            .key(6)?
            .array(MAX_ATTACHMENTS)?
            .collect(AttachmentRef::decode)?;
        let attestation = Attestation::decode(map.key(7)?)?;
        map.end()?;
        Ok(Self {
            persona,
            alias_version,
            client_time,
            payload_kind,
            payload,
            attachments,
            attestation,
        })
    }
}

impl Revision {
    pub(crate) fn private_canonical(&self) -> Vec<u8> {
        RevisionPrivate {
            persona: self.body.persona,
            alias_version: self.body.alias_version,
            client_time: self.body.client_time,
            payload_kind: self.body.payload_kind,
            payload: self.body.payload.clone(),
            attachments: self.body.attachments.clone(),
            attestation: self.attestation,
        }
        .to_canonical()
    }

    pub(crate) fn from_private_canonical(
        bytes: &[u8],
        semantic: RevisionSemanticFields,
    ) -> codec::Result<Self> {
        let private = RevisionPrivate::from_canonical(bytes)?;
        let body = RevisionBody {
            version: semantic.version,
            revision_id: semantic.revision_id,
            parents: semantic.parents,
            key_epoch: semantic.key_epoch,
            selection_lineage: semantic.selection_lineage,
            grant_id: semantic.grant_id,
            scope: semantic.scope,
            grant_commitment: semantic.grant_commitment,
            parent_manifest: semantic.parent_manifest,
            parent_generation: semantic.parent_generation,
            persona: private.persona,
            alias_version: private.alias_version,
            client_time: private.client_time,
            payload_kind: private.payload_kind,
            payload: private.payload,
            attachments: private.attachments,
        };
        body.validate()
            .map_err(|_| codec::CodecError::Invalid("revision body is not canonical"))?;
        Ok(Self {
            body,
            attestation: private.attestation,
        })
    }
}

/// A revision is structurally invalid or fails verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevisionError {
    /// More parents than [`MAX_PARENTS`].
    #[error("a revision may name at most {MAX_PARENTS} parents")]
    TooManyParents,
    /// Parents are not in strictly ascending order.
    #[error("parent hashes must be a strictly ascending set")]
    UnorderedParents,
    /// More attachments than [`MAX_ATTACHMENTS`].
    #[error("a revision may name at most {MAX_ATTACHMENTS} attachments")]
    TooManyAttachments,
    /// Attachments are not in strictly ascending order.
    #[error("attachment references must be a strictly ascending set")]
    UnorderedAttachments,
    /// The payload exceeds [`MAX_PAYLOAD_LEN`].
    #[error("revision payload exceeds {MAX_PAYLOAD_LEN} bytes")]
    PayloadTooLarge,
    /// A patch must have exactly one parent.
    #[error("a patch revision must name exactly one parent")]
    PatchWithoutSingleParent,
    /// The attestation is of a different mode than required.
    #[error("expected {expected} attribution, found {found}")]
    AttributionMismatch {
        /// The mode the Drop is configured for.
        expected: AttributionMode,
        /// The mode the revision actually carries.
        found: AttributionMode,
    },
    /// The signature or tag did not verify.
    #[error("revision attestation did not verify")]
    BadSignature,
    /// Group-ambiguous verification needs the content epoch key.
    #[error("group-ambiguous verification requires the content epoch key")]
    MissingEpochKey,
    /// The revision names no Grant retained by the authenticated Head.
    #[error("revision names an unknown Grant")]
    UnknownGrant,
    /// The claimed Persona, rights, or Grant commitment does not match the Grant.
    #[error("revision attribution does not match its authenticated Grant")]
    GrantAttributionMismatch,
    /// The revision is not bound to this Drop and a concrete Head generation.
    #[error("revision is bound to the wrong Head context")]
    WrongHeadContext,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use crate::objects::Document;

    fn persona(byte: u8) -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32]))
    }

    fn body(persona_key: &SigningKey, parents: Vec<Digest>) -> RevisionBody {
        let mut parents = parents;
        parents.sort_unstable();
        RevisionBody {
            version: Version::CURRENT,
            revision_id: RevisionId::from_bytes([1; 16]),
            parents,
            key_epoch: 0,
            selection_lineage: 0,
            grant_id: crate::ids::ROOT_GRANT_ID,
            scope: DropScope::from_bytes([4; 16]),
            grant_commitment: Digest::from_bytes([5; 32]),
            parent_manifest: Digest::from_bytes([6; 32]),
            parent_generation: 1,
            persona: persona_key.verifying_key(),
            alias_version: 1,
            client_time: Timestamp::from_secs(1_700_000_000),
            payload_kind: PayloadKind::Snapshot,
            payload: Document::single("a.txt", "hello").to_canonical(),
            attachments: Vec::new(),
        }
    }

    #[test]
    fn audit_signatures_verify_and_are_persona_bound() {
        let key = persona(1);
        let revision = Revision::sign(body(&key, vec![]), &key);
        revision.verify(AttributionMode::Audit, None).unwrap();

        // A revision claiming a different Persona does not verify.
        let mut forged = revision.clone();
        forged.body.persona = persona(2).verifying_key();
        assert_eq!(
            forged.verify(AttributionMode::Audit, None),
            Err(RevisionError::BadSignature)
        );
    }

    type Mutation = Box<dyn Fn(&mut RevisionBody)>;

    /// §6.2.9: the signature must cover every field a mutation holder could alter.
    #[test]
    fn every_body_field_is_covered_by_the_signature() {
        let key = persona(1);
        let original = Revision::sign(body(&key, vec![]), &key);

        let mutations: Vec<Mutation> = vec![
            Box::new(|b| b.scope = DropScope::from_bytes([8; 16])),
            Box::new(|b| b.revision_id = RevisionId::from_bytes([9; 16])),
            Box::new(|b| b.parents = vec![Digest::from_bytes([1; 32])]),
            Box::new(|b| b.key_epoch = 7),
            Box::new(|b| b.grant_id = GrantId::from_bytes([4; 16])),
            Box::new(|b| b.grant_commitment = Digest::from_bytes([7; 32])),
            Box::new(|b| b.parent_manifest = Digest::from_bytes([8; 32])),
            Box::new(|b| b.parent_generation = 2),
            Box::new(|b| b.persona = persona(9).verifying_key()),
            Box::new(|b| b.alias_version = 99),
            Box::new(|b| b.client_time = Timestamp::from_secs(0)),
            Box::new(|b| b.payload_kind = PayloadKind::Patch),
            Box::new(|b| b.payload = Document::single("a.txt", "tampered").to_canonical()),
            Box::new(|b| {
                b.attachments = vec![AttachmentRef {
                    digest: Digest::from_bytes([2; 32]),
                    len: 10,
                }];
            }),
            Box::new(|b| b.version = Version::with_suite(crate::suite::Suite::Hybrid)),
        ];

        for (index, mutate) in mutations.iter().enumerate() {
            let mut tampered = original.clone();
            mutate(&mut tampered.body);
            if tampered.body.payload_kind == PayloadKind::Patch && tampered.body.parents.len() != 1
            {
                continue;
            }
            assert_eq!(
                tampered.verify(AttributionMode::Audit, None),
                Err(RevisionError::BadSignature),
                "mutation {index} was not covered by the signature"
            );
        }
    }

    #[test]
    fn a_valid_signature_by_an_arbitrary_persona_is_not_grant_authority() {
        let granted_persona = persona(1);
        let attacker_persona = persona(2);
        let grant = super::super::GrantRecord::root(
            persona(3).verifying_key(),
            granted_persona.verifying_key(),
            Timestamp::from_secs(1_800_000_000),
        );
        let mut claimed = body(&attacker_persona, vec![]);
        claimed.grant_commitment = grant.attribution_commitment();
        let revision = Revision::sign(claimed, &attacker_persona);

        assert_eq!(
            revision.verify_authorized(
                AttributionMode::Audit,
                None,
                DropScope::from_bytes([4; 16]),
                &[grant],
            ),
            Err(RevisionError::GrantAttributionMismatch),
        );
    }

    #[test]
    fn group_tags_verify_only_under_the_right_epoch_key() {
        let key = persona(3);
        let epoch_key = SymmetricKey::new([7; 32]);
        let revision = Revision::tag_group(body(&key, vec![]), &epoch_key);
        revision
            .verify(AttributionMode::GroupAmbiguous, Some(&epoch_key))
            .unwrap();
        assert_eq!(
            revision.verify(
                AttributionMode::GroupAmbiguous,
                Some(&SymmetricKey::new([8; 32]))
            ),
            Err(RevisionError::BadSignature)
        );
        assert_eq!(
            revision.verify(AttributionMode::GroupAmbiguous, None),
            Err(RevisionError::MissingEpochKey)
        );
    }

    /// §14: a group tag must never be accepted where a signature is required.
    #[test]
    fn attribution_modes_do_not_substitute_for_one_another() {
        let key = persona(1);
        let epoch_key = SymmetricKey::new([7; 32]);
        let signed = Revision::sign(body(&key, vec![]), &key);
        let tagged = Revision::tag_group(body(&key, vec![]), &epoch_key);
        let bare = Revision::unattributed(body(&key, vec![]));

        assert!(matches!(
            signed.verify(AttributionMode::GroupAmbiguous, Some(&epoch_key)),
            Err(RevisionError::AttributionMismatch { .. })
        ));
        assert!(matches!(
            tagged.verify(AttributionMode::Audit, None),
            Err(RevisionError::AttributionMismatch { .. })
        ));
        assert!(matches!(
            bare.verify(AttributionMode::Audit, None),
            Err(RevisionError::AttributionMismatch { .. })
        ));
        bare.verify(AttributionMode::Unattributed, None).unwrap();
    }

    #[test]
    fn attribution_modes_state_their_evidentiary_meaning() {
        assert!(AttributionMode::Audit.is_transferable());
        assert!(!AttributionMode::GroupAmbiguous.is_transferable());
        assert!(!AttributionMode::Unattributed.is_transferable());
        assert!(
            AttributionMode::GroupAmbiguous
                .evidentiary_meaning()
                .contains("forged")
        );
    }

    #[test]
    fn the_semantic_hash_is_independent_of_the_private_attestation() {
        let key = persona(1);
        let revision = Revision::sign(body(&key, vec![]), &key);
        let stripped = Revision::unattributed(revision.body.clone());
        assert_eq!(revision.hash(), stripped.hash());
        assert_ne!(revision.to_canonical(), stripped.to_canonical());
    }

    #[test]
    fn sealing_refuses_private_topology_that_disagrees_with_the_public_envelope() {
        let key = persona(1);
        let epoch_key = SymmetricKey::new([7; 32]);
        let revision = Revision::sign(body(&key, Vec::new()), &key);
        let semantic = crate::objects::ChildSemantic::revision(
            revision.body.revision_id,
            &[Digest::from_bytes([9; 32])],
            revision.body.key_epoch,
            revision.body.selection_lineage,
        )
        .unwrap();
        let header = crate::objects::ObjectHeader::new(
            revision.body.version,
            crate::objects::ObjectKind::Revision,
            revision.body.key_epoch,
            crate::objects::Discriminator::from_id(revision.body.revision_id.to_bytes()),
        )
        .with_child_context(crate::objects::ChildContext {
            anchor: Locator::from_bytes([8; 32]),
            scope: revision.body.scope,
            head_manifest: revision.body.parent_manifest,
            head_generation: revision.body.parent_generation,
            grant_id: revision.body.grant_id,
            grant_commitment: revision.body.grant_commitment,
            semantic: Some(semantic),
        });

        assert!(
            crate::objects::seal_revision(
                header,
                Locator::from_bytes([10; 32]),
                &epoch_key,
                crate::padding::Profile::PowerOfTwo,
                0,
                &revision,
            )
            .is_err()
        );
    }

    #[test]
    fn revisions_round_trip_for_every_mode() {
        let key = persona(1);
        let epoch_key = SymmetricKey::new([7; 32]);
        for revision in [
            Revision::sign(body(&key, vec![]), &key),
            Revision::tag_group(body(&key, vec![]), &epoch_key),
            Revision::unattributed(body(&key, vec![])),
        ] {
            assert_eq!(
                Revision::from_canonical(&revision.to_canonical()).unwrap(),
                revision
            );
            assert_eq!(
                revision.hash(),
                Revision::from_canonical(&revision.to_canonical())
                    .unwrap()
                    .hash()
            );
        }
    }

    #[test]
    fn parent_sets_must_be_canonically_ordered() {
        let key = persona(1);
        let mut candidate = body(&key, vec![]);
        candidate.parents = vec![Digest::from_bytes([2; 32]), Digest::from_bytes([1; 32])];
        assert_eq!(candidate.validate(), Err(RevisionError::UnorderedParents));
        assert!(RevisionBody::from_canonical(&candidate.to_canonical()).is_err());

        candidate.parents = vec![Digest::from_bytes([1; 32]), Digest::from_bytes([1; 32])];
        assert_eq!(candidate.validate(), Err(RevisionError::UnorderedParents));
    }

    #[test]
    fn a_patch_requires_exactly_one_parent() {
        let key = persona(1);
        let mut candidate = body(&key, vec![]);
        candidate.payload_kind = PayloadKind::Patch;
        assert_eq!(
            candidate.validate(),
            Err(RevisionError::PatchWithoutSingleParent)
        );
        candidate.parents = vec![Digest::from_bytes([1; 32])];
        candidate.validate().unwrap();
    }

    #[test]
    fn dag_shape_is_reported_correctly() {
        let key = persona(1);
        assert!(body(&key, vec![]).is_initial());
        assert!(!body(&key, vec![Digest::from_bytes([1; 32])]).is_merge());
        assert!(
            body(
                &key,
                vec![Digest::from_bytes([1; 32]), Digest::from_bytes([2; 32])]
            )
            .is_merge()
        );
    }
}
