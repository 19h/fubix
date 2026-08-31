//! Protocol objects: what is encrypted, how it is bound, and what it means.
//!
//! Immutable objects and catalog slots are sealed through one pipeline:
//!
//! ```text
//! value  --canonical encode-->  bytes
//!        --compress----------->  framed bytes        (compress-then-encrypt, §20.3)
//!        --pad---------------->  length class        (§20.1 / §20.2)
//!        --seal--------------->  committing AEAD     (crypto::aead)
//! ```
//!
//! For immutable objects and catalog slots, the associated data is an
//! [`ObjectHeader`] plus the object's locator. That binds protocol version,
//! algorithm suite, object type, key epoch, and discriminator into the
//! ciphertext (§13.1).
//!
//! A Head uses the same pipeline independently for each semantic cell. Unchanged
//! cells are carried byte-for-byte across a generation, so the service can
//! enforce which encrypted cell a signed operation is allowed to replace without
//! learning that cell's plaintext. Its stable cell AAD binds the locator and cell
//! identity; decoded version and epoch are cross-checked with the clear header.

pub mod authorization;
pub mod catalog;
pub mod document;
pub mod grant;
pub mod head;
pub mod revision;
pub mod transition;
pub mod visibility;

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::compress::{self, CompressError};
use crate::crypto::{
    AeadError, Digest, RandomError, Signature, SigningKey, SymmetricKey, aead, hash, kdf,
};
use crate::ids::{DropScope, EventId, GrantId, Locator, RequestNonce, RevisionId};
use crate::keys::LocatorKey;
use crate::padding::{self, PaddingError, Profile};
use crate::suite::Version;

pub use authorization::{
    AuthorizationIntent, AuthorizationRef, AuthorizedOperation, HeadAuthorization,
    PolicyTransitionEvidence, authorities_well_formed, policy_transition_valid,
};
pub use catalog::{
    CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness, SlotAddress,
    catalog_epochs,
};
pub use document::{Document, DocumentError, DocumentFile, DocumentPatch, MediaKind};
pub use grant::{
    Grant, GrantAcceptance, GrantAuthorityPolicy, GrantError, GrantOffer, GrantQuota, GrantRecord,
    Invitation, TargetScope, WrappedCapabilities,
};
pub use head::{
    EpochCutover, HeadManifest, HeadState, PriorHistoryPolicy, VisibilityMark, WitnessCheckpoint,
};
pub use revision::{
    AttachmentRef, Attestation, AttributionMode, PayloadKind, Revision, RevisionBody, RevisionError,
};
pub use transition::{
    HeadTransition, MAX_AUTHORIZATION_PROOFS, MAX_HISTORY_OBJECTS, RepairEvidence, TransitionError,
    TransitionKind, TransitionRef,
};
pub use visibility::{
    Audience, VisibilityBody, VisibilityEvent, VisibilityTimeSource, replay as replay_visibility,
};

/// The type of an encrypted object.
///
/// This value is authenticated, so an object cannot be reinterpreted as one of
/// another type even by a party that holds the right key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectKind {
    /// The generation-controlled Head of a Drop.
    Head = 1,
    /// An immutable revision.
    Revision = 2,
    /// An immutable visibility event.
    Visibility = 3,
    /// One slot of the epoch-sharded Shelf catalog.
    CatalogSlot = 4,
    /// An immutable attachment body.
    Attachment = 5,
    /// A Grant offer sealed to an invitation key.
    GrantEnvelope = 6,
    /// An immutable, server-verifiable Head semantic-transition certificate.
    HeadTransition = 7,
    /// Immutable proof that one Head operation was authorized at its predecessor.
    HeadAuthorization = 8,
}

/// The only authoritative logical relation of an encrypted history child.
///
/// Content ciphertext contains payload and mode-specific attestation only. The
/// server can therefore validate this relation before publication, while AEAD
/// binds the private content to the same public envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildSemantic {
    /// Revision identity and exact DAG parent set.
    Revision {
        /// Random immutable revision identity.
        revision_id: RevisionId,
        /// Bounded canonical parent set.
        parents: Vec<Digest>,
        /// The sole semantic content-epoch claim for this child.
        key_epoch: u32,
        /// Selection lineage in which this child may be published.
        selection_lineage: u64,
    },
    /// Visibility identity, target, and exact predecessor.
    Visibility {
        /// Random immutable event identity.
        event_id: EventId,
        /// Revision whose presentation changes.
        target: Digest,
        /// Prior visibility event.
        parent: Option<Digest>,
        /// The sole semantic content-epoch claim for this child.
        key_epoch: u32,
        /// Selection lineage in which this child may be published.
        selection_lineage: u64,
    },
}

impl ChildSemantic {
    /// Builds a canonical revision relation.
    pub fn revision(
        revision_id: RevisionId,
        values: &[Digest],
        key_epoch: u32,
        selection_lineage: u64,
    ) -> codec::Result<Self> {
        if values.len() > head::MAX_HEADS || values.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(codec::CodecError::Invalid(
                "revision semantic parents are not a bounded canonical set",
            ));
        }
        Ok(Self::Revision {
            revision_id,
            parents: values.to_vec(),
            key_epoch,
            selection_lineage,
        })
    }

    /// Builds a visibility relation.
    pub const fn visibility(
        event_id: EventId,
        target: Digest,
        parent: Option<Digest>,
        key_epoch: u32,
        selection_lineage: u64,
    ) -> Self {
        Self::Visibility {
            event_id,
            target,
            parent,
            key_epoch,
            selection_lineage,
        }
    }

    /// Authenticated content epoch for this child.
    pub const fn key_epoch(&self) -> u32 {
        match self {
            Self::Revision { key_epoch, .. } | Self::Visibility { key_epoch, .. } => *key_epoch,
        }
    }

    /// Authenticated selection lineage for this child.
    pub const fn selection_lineage(&self) -> u64 {
        match self {
            Self::Revision {
                selection_lineage, ..
            }
            | Self::Visibility {
                selection_lineage, ..
            } => *selection_lineage,
        }
    }

    /// Revision parents, or `None` for a visibility event.
    pub fn revision_parents(&self) -> Option<&[Digest]> {
        match self {
            Self::Revision { parents, .. } => Some(parents),
            Self::Visibility { .. } => None,
        }
    }

    /// Visibility predecessor, or `None` for a revision.
    pub const fn visibility_parent(&self) -> Option<Option<Digest>> {
        match self {
            Self::Revision { .. } => None,
            Self::Visibility { parent, .. } => Some(*parent),
        }
    }

    /// Visibility target, or `None` for a revision.
    pub const fn visibility_target(&self) -> Option<Digest> {
        match self {
            Self::Revision { .. } => None,
            Self::Visibility { target, .. } => Some(*target),
        }
    }
}

impl Encode for ChildSemantic {
    fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Revision {
                revision_id,
                parents,
                key_epoch,
                selection_lineage,
            } => {
                let mut map = writer.map(5);
                map.key(1).uint(1);
                revision_id.encode(map.key(2));
                let mut list = map.key(3).array(parents.len());
                for parent in parents {
                    parent.encode(list.item());
                }
                list.finish();
                map.key(4).uint(u64::from(*key_epoch));
                map.key(5).uint(*selection_lineage);
                map.finish();
            }
            Self::Visibility {
                event_id,
                target,
                parent,
                key_epoch,
                selection_lineage,
            } => {
                let mut map = writer.map(6);
                map.key(1).uint(2);
                event_id.encode(map.key(2));
                target.encode(map.key(3));
                match parent {
                    None => map.key(4).null(),
                    Some(parent) => parent.encode(map.key(4)),
                }
                map.key(5).uint(u64::from(*key_epoch));
                map.key(6).uint(*selection_lineage);
                map.finish();
            }
        }
    }
}

impl Decode for ChildSemantic {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        match map.key(1)?.uint()? {
            1 => {
                let revision_id = RevisionId::decode(map.key(2)?)?;
                let parents = map
                    .key(3)?
                    .array(head::MAX_HEADS)?
                    .collect(Digest::decode)?;
                let key_epoch = map.key(4)?.u32()?;
                let selection_lineage = map.key(5)?.uint()?;
                map.end()?;
                Self::revision(revision_id, &parents, key_epoch, selection_lineage)
            }
            2 => {
                let event_id = EventId::decode(map.key(2)?)?;
                let target = Digest::decode(map.key(3)?)?;
                let parent = map.key(4)?.option(Digest::decode)?;
                let key_epoch = map.key(5)?.u32()?;
                let selection_lineage = map.key(6)?.uint()?;
                map.end()?;
                if target == Digest::default() {
                    return Err(codec::CodecError::Invalid(
                        "visibility semantic target is empty",
                    ));
                }
                Ok(Self::visibility(
                    event_id,
                    target,
                    parent,
                    key_epoch,
                    selection_lineage,
                ))
            }
            _ => Err(codec::CodecError::Invalid("unknown child semantic kind")),
        }
    }
}

/// Clear, authenticated authorization context of an immutable Drop child.
///
/// Values are opaque commitments. They let the server enforce a live Head
/// relationship and let readers compare the decrypted object's claims with the
/// exact creation context that was AEAD-bound to its ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildContext {
    /// Stable management and expiry-group anchor.
    pub anchor: Locator,
    /// Opaque Drop scope copied from the current signed Head manifest.
    pub scope: DropScope,
    /// Exact Head manifest current at authorization.
    pub head_manifest: Digest,
    /// Generation of that manifest.
    pub head_generation: u64,
    /// Grant that signed the creation request.
    pub grant_id: GrantId,
    /// Stable attribution commitment of that Grant.
    pub grant_commitment: Digest,
    /// Public authoritative history relation, present exactly for revisions and
    /// visibility events.
    pub semantic: Option<ChildSemantic>,
}

impl ChildContext {
    /// Computes the logical node identity selected by a Head transition.
    pub fn semantic_digest(&self, version: Version, kind: ObjectKind) -> Option<Digest> {
        let semantic = self.semantic.as_ref()?;
        if !matches!(
            (kind, semantic),
            (ObjectKind::Revision, ChildSemantic::Revision { .. })
                | (ObjectKind::Visibility, ChildSemantic::Visibility { .. })
        ) {
            return None;
        }
        let mut writer = Writer::with_capacity(512);
        let mut map = writer.map(7);
        version.encode(map.key(1));
        kind.encode(map.key(2));
        self.scope.encode(map.key(3));
        self.head_manifest.encode(map.key(4));
        map.key(5).uint(self.head_generation);
        {
            let mut authority = map.key(6).map(2);
            self.grant_id.encode(authority.key(1));
            self.grant_commitment.encode(authority.key(2));
            authority.finish();
        }
        semantic.encode(map.key(7));
        map.finish();
        Some(hash::tagged(
            crate::labels::CHILD_SEMANTIC,
            &[&writer.into_vec()],
        ))
    }
}

impl Encode for ChildContext {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(7);
        self.anchor.encode(map.key(1));
        self.scope.encode(map.key(2));
        self.head_manifest.encode(map.key(3));
        map.key(4).uint(self.head_generation);
        self.grant_id.encode(map.key(5));
        self.grant_commitment.encode(map.key(6));
        match &self.semantic {
            None => map.key(7).null(),
            Some(semantic) => semantic.encode(map.key(7)),
        }
        map.finish();
    }
}

impl Decode for ChildContext {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let anchor = Locator::decode(map.key(1)?)?;
        let scope = DropScope::decode(map.key(2)?)?;
        let head_manifest = Digest::decode(map.key(3)?)?;
        let head_generation = map.key(4)?.uint()?;
        let grant_id = GrantId::decode(map.key(5)?)?;
        let grant_commitment = Digest::decode(map.key(6)?)?;
        let semantic = map.key(7)?.option(ChildSemantic::decode)?;
        map.end()?;
        if head_generation == 0 || head_manifest == Digest::default() {
            return Err(codec::CodecError::Invalid(
                "child has no concrete Head context",
            ));
        }
        Ok(Self {
            anchor,
            scope,
            head_manifest,
            head_generation,
            grant_id,
            grant_commitment,
            semantic,
        })
    }
}

impl ObjectKind {
    /// The wire code point.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parses a wire code point.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::Head),
            2 => Some(Self::Revision),
            3 => Some(Self::Visibility),
            4 => Some(Self::CatalogSlot),
            5 => Some(Self::Attachment),
            6 => Some(Self::GrantEnvelope),
            7 => Some(Self::HeadTransition),
            8 => Some(Self::HeadAuthorization),
            _ => None,
        }
    }

    /// Whether objects of this kind may ever be replaced in place.
    ///
    /// Only two kinds are mutable, and both are compare-and-swap cells with a
    /// monotonic generation. Everything else is write-once, which is what makes
    /// the revision history append-only rather than an array inside a replaceable
    /// blob (§6.2.4).
    pub const fn is_mutable(self) -> bool {
        matches!(self, Self::Head | Self::CatalogSlot)
    }

    /// A short name for diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Head => "head",
            Self::Revision => "revision",
            Self::Visibility => "visibility",
            Self::CatalogSlot => "catalog-slot",
            Self::Attachment => "attachment",
            Self::GrantEnvelope => "grant-envelope",
            Self::HeadTransition => "head-transition",
            Self::HeadAuthorization => "head-authorization",
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Encode for ObjectKind {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(u64::from(self.code()));
    }
}

impl Decode for ObjectKind {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let code = reader.u16()?;
        Self::from_code(code).ok_or(codec::CodecError::Invalid("unknown object kind"))
    }
}

/// The value that makes one version of one object unique within its Drop.
///
/// A generation for a mutable cell, an identifier for an immutable object. It is
/// authenticated, so a replay of an older generation cannot be presented as the
/// current one without failing decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Discriminator([u8; 16]);

impl Discriminator {
    /// For a mutable cell, from its generation.
    pub fn from_generation(generation: u64) -> Self {
        let mut bytes = [0u8; 16];
        if let Some(tail) = bytes.get_mut(8..) {
            tail.copy_from_slice(&generation.to_be_bytes());
        }
        Self(bytes)
    }

    /// For an immutable object, from its identifier.
    pub const fn from_id(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Interprets a mutable-object discriminator as a generation.
    pub fn generation(self) -> Option<u64> {
        if self.0[..8] != [0u8; 8] {
            return None;
        }
        Some(u64::from_be_bytes(self.0[8..].try_into().ok()?))
    }
}

/// The cleartext header of a sealed object, and its associated data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectHeader {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// The type of the sealed object.
    pub kind: ObjectKind,
    /// Which content epoch's key seals this object.
    pub key_epoch: u32,
    /// What makes this object version unique.
    pub discriminator: Discriminator,
    /// Actual encrypted Head-cell commitments, present exactly for Head objects.
    pub head_manifest: Option<HeadManifest>,
    /// Creation authorization context, present only for immutable Drop children.
    pub child_context: Option<ChildContext>,
}

impl ObjectHeader {
    /// Builds a header.
    pub const fn new(
        version: Version,
        kind: ObjectKind,
        key_epoch: u32,
        discriminator: Discriminator,
    ) -> Self {
        Self {
            version,
            kind,
            key_epoch,
            discriminator,
            head_manifest: None,
            child_context: None,
        }
    }

    /// Attaches server-recomputable commitments to the actual Head ciphertexts.
    #[must_use]
    pub fn with_head_manifest(mut self, manifest: HeadManifest) -> Self {
        self.head_manifest = Some(manifest);
        self
    }

    /// Binds an immutable child to the live Head and Grant that created it.
    #[must_use]
    pub fn with_child_context(mut self, context: ChildContext) -> Self {
        self.child_context = Some(context);
        self
    }

    /// The associated data for this object at `locator`.
    ///
    /// The locator is *bound but not transmitted*: both parties know it
    /// independently, so including it in the associated data costs nothing and
    /// prevents a server from serving object A's ciphertext at object B's
    /// address.
    pub fn associated_data(&self, locator: Locator) -> Vec<u8> {
        let mut writer = Writer::with_capacity(64);
        self.encode(&mut writer);
        let mut out = writer.into_vec();
        out.extend_from_slice(locator.as_bytes());
        out
    }
}

impl Encode for ObjectHeader {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        self.version.encode(map.key(1));
        self.kind.encode(map.key(2));
        map.key(3).uint(u64::from(self.key_epoch));
        map.key(4).bytes(self.discriminator.as_bytes());
        match self.head_manifest {
            None => map.key(5).null(),
            Some(manifest) => manifest.encode(map.key(5)),
        }
        match &self.child_context {
            None => map.key(6).null(),
            Some(context) => context.encode(map.key(6)),
        }
        map.finish();
    }
}

impl Decode for ObjectHeader {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let kind = ObjectKind::decode(map.key(2)?)?;
        let key_epoch = map.key(3)?.u32()?;
        let discriminator = Discriminator(map.key(4)?.byte_array::<16>()?);
        let head_manifest = map.key(5)?.option(HeadManifest::decode)?;
        let child_context = map.key(6)?.option(ChildContext::decode)?;
        map.end()?;
        if (kind == ObjectKind::Head) != head_manifest.is_some() {
            return Err(codec::CodecError::Invalid(
                "Head manifest presence does not match object kind",
            ));
        }
        if kind.is_mutable() && child_context.is_some() {
            return Err(codec::CodecError::Invalid(
                "mutable object carries child context",
            ));
        }
        if child_context.as_ref().is_some_and(|context| {
            let history = matches!(kind, ObjectKind::Revision | ObjectKind::Visibility);
            history != context.semantic.is_some()
                || (history
                    && (context.semantic_digest(version, kind).is_none()
                        || context
                            .semantic
                            .as_ref()
                            .is_none_or(|semantic| semantic.key_epoch() != key_epoch)))
        }) || (matches!(kind, ObjectKind::Revision | ObjectKind::Visibility)
            && child_context.is_none())
        {
            return Err(codec::CodecError::Invalid(
                "history child has no authoritative semantic envelope",
            ));
        }
        Ok(Self {
            version,
            kind,
            key_epoch,
            discriminator,
            head_manifest,
            child_context,
        })
    }
}

/// A sealed object as it is stored and transmitted.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedObject {
    /// Cleartext header, which is also part of the associated data.
    pub header: ObjectHeader,
    /// Padded, compressed, encrypted body, or a canonical encrypted-cell bundle
    /// for a Head.
    pub ciphertext: Vec<u8>,
}

impl SealedObject {
    /// The stored size, which is what a server and a network observer see.
    pub fn stored_len(&self) -> usize {
        self.ciphertext.len()
    }
}

impl fmt::Debug for SealedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedObject")
            .field("header", &self.header)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl Encode for SealedObject {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.header.encode(map.key(1));
        map.key(2).bytes(&self.ciphertext);
        map.finish();
    }
}

impl Decode for SealedObject {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let header = ObjectHeader::decode(map.key(1)?)?;
        let ciphertext = map
            .key(2)?
            .bytes_max(padding::MAX_PAYLOAD + aead::OVERHEAD)?
            .to_vec();
        map.end()?;
        Ok(Self { header, ciphertext })
    }
}

/// The semantic Head cell replaced by one authorized operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadChange {
    /// Initial publication of a Head.
    Genesis,
    /// Current revision-tip selection.
    Selection,
    /// Visibility-log tip.
    Visibility,
    /// Current expiry.
    Expiry,
    /// Content-key epoch plus authenticated full-state snapshot selection.
    EpochCutover,
    /// Grant set.
    Grants,
    /// Witness receipt.
    Witness,
    /// Controller snapshot that quarantines the prior semantic chain.
    Repair,
    /// Controller import that installs a fresh current-lineage history floor.
    HistoricalImport,
}

impl HeadChange {
    /// Stable wire code used by the signed transition manifest.
    pub const fn code(self) -> u64 {
        match self {
            Self::Genesis => 0,
            Self::Selection => 1,
            Self::Visibility => 2,
            Self::Expiry => 3,
            Self::EpochCutover => 4,
            Self::Grants => 5,
            Self::Witness => 6,
            Self::Repair => 7,
            Self::HistoricalImport => 8,
        }
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Genesis),
            1 => Some(Self::Selection),
            2 => Some(Self::Visibility),
            3 => Some(Self::Expiry),
            4 => Some(Self::EpochCutover),
            5 => Some(Self::Grants),
            6 => Some(Self::Witness),
            7 => Some(Self::Repair),
            8 => Some(Self::HistoricalImport),
            _ => None,
        }
    }
}

/// Independently authenticated ciphertexts that make up a Head.
///
/// The selected hashes are clear opaque commitments used only to distinguish an
/// edit from branch resolution. They do not reveal revision locators without the
/// Drop's secret locator key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadCiphertexts {
    /// Public shape of the revision-selection cell.
    pub selected_heads: Vec<Digest>,
    /// Public opaque visibility pointer used by transition verification.
    pub visibility_tip: Option<Digest>,
    /// Authenticated monotonic generation.
    pub generation: Vec<u8>,
    /// Version, attribution mode, padding, and absolute lifetime boundary.
    pub immutable: Vec<u8>,
    /// Current revision-tip selection.
    pub selection: Vec<u8>,
    /// Visibility-log tip.
    pub visibility: Vec<u8>,
    /// Content-key epoch.
    pub epoch: Vec<u8>,
    /// Current expiry.
    pub expiry: Vec<u8>,
    /// Grant records.
    pub grants: Vec<u8>,
    /// Witness receipt.
    pub witness: Vec<u8>,
    /// Per-cell AEAD tags bound to the signed aggregate manifest, in cell-id order.
    pub bindings: Vec<Vec<u8>>,
}

impl HeadCiphertexts {
    fn cell_commitments(&self) -> [Digest; 8] {
        let mut selection = Writer::with_capacity(self.selection.len().saturating_add(128));
        let mut list = selection.array(self.selected_heads.len());
        for head in &self.selected_heads {
            head.encode(list.item());
        }
        list.finish();
        selection.bytes(&self.selection);
        let mut visibility = Writer::with_capacity(self.visibility.len().saturating_add(40));
        match self.visibility_tip {
            None => visibility.null(),
            Some(tip) => tip.encode(&mut visibility),
        }
        visibility.bytes(&self.visibility);
        [
            hash::tagged(crate::labels::HEAD_GENERATION, &[&self.generation]),
            hash::tagged(crate::labels::HEAD_IMMUTABLE, &[&self.immutable]),
            hash::tagged(crate::labels::HEAD_SELECTION, &[&selection.into_vec()]),
            hash::tagged(crate::labels::HEAD_VISIBILITY, &[&visibility.into_vec()]),
            hash::tagged(crate::labels::HEAD_EPOCH, &[&self.epoch]),
            hash::tagged(crate::labels::HEAD_EXPIRY, &[&self.expiry]),
            hash::tagged(crate::labels::HEAD_GRANTS, &[&self.grants]),
            hash::tagged(crate::labels::HEAD_WITNESS, &[&self.witness]),
        ]
    }

    /// Whether the exact inner cells are the cells signed by `manifest`.
    pub fn matches_manifest(&self, manifest: &HeadManifest) -> bool {
        let [
            generation,
            immutable,
            selection,
            visibility,
            epoch,
            expiry,
            grants,
            witness,
        ] = self.cell_commitments();
        manifest.generation_cell == generation
            && manifest.immutable == immutable
            && manifest.revision_selection == selection
            && manifest.visibility == visibility
            && manifest.epoch == epoch
            && manifest.expiry == expiry
            && manifest.grants == grants
            && manifest.witness == witness
    }

    /// Signs one canonical statement over every exact Head cell and transition field.
    #[expect(
        clippy::too_many_arguments,
        reason = "the aggregate manifest deliberately binds the full transition"
    )]
    pub fn sign_manifest(
        &self,
        scope: DropScope,
        version: Version,
        attribution: AttributionMode,
        generation: u64,
        previous: Option<Digest>,
        change: HeadChange,
        transition_nonce: RequestNonce,
        witness_anchor: Option<Digest>,
        key_epoch: u32,
        selection_lineage: u64,
        policy_epoch: u64,
        revocation_epoch: u64,
        effective_expiry: crate::time::Timestamp,
        absolute_max_expiry: crate::time::Timestamp,
        transition: Option<TransitionRef>,
        authorization: Option<AuthorizationRef>,
        authority_commitment: Digest,
        authorizer: GrantId,
        signer: &SigningKey,
    ) -> HeadManifest {
        let [
            generation_cell,
            immutable,
            revision_selection,
            visibility,
            epoch,
            expiry,
            grants,
            witness,
        ] = self.cell_commitments();
        HeadManifest {
            version,
            scope,
            attribution,
            generation,
            previous,
            transition_nonce,
            change,
            generation_cell,
            immutable,
            revision_selection,
            visibility,
            epoch,
            expiry,
            grants,
            witness,
            transition,
            authorization,
            authority_commitment,
            witness_anchor,
            key_epoch,
            selection_lineage,
            policy_epoch,
            revocation_epoch,
            effective_expiry,
            absolute_max_expiry,
            authorizer,
            authorizer_key: signer.verifying_key(),
            signature: Signature::from_bytes([0; 64]),
        }
        .sign(signer)
    }
}

impl Encode for HeadCiphertexts {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(11);
        let mut heads = map.key(1).array(self.selected_heads.len());
        for head in &self.selected_heads {
            head.encode(heads.item());
        }
        heads.finish();
        map.key(2).bytes(&self.generation);
        map.key(3).bytes(&self.immutable);
        map.key(4).bytes(&self.selection);
        map.key(5).bytes(&self.visibility);
        map.key(6).bytes(&self.epoch);
        map.key(7).bytes(&self.expiry);
        map.key(8).bytes(&self.grants);
        map.key(9).bytes(&self.witness);
        let mut bindings = map.key(10).array(self.bindings.len());
        for binding in &self.bindings {
            bindings.item().bytes(binding);
        }
        bindings.finish();
        match self.visibility_tip {
            None => map.key(11).null(),
            Some(tip) => tip.encode(map.key(11)),
        }
        map.finish();
    }
}

impl Decode for HeadCiphertexts {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let selected_heads = map
            .key(1)?
            .array(head::MAX_HEADS)?
            .collect(Digest::decode)?;
        if selected_heads.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(codec::CodecError::Invalid(
                "Head selection must be strictly ordered",
            ));
        }
        let limit = padding::MAX_PAYLOAD + aead::OVERHEAD;
        let generation = map.key(2)?.bytes_max(limit)?.to_vec();
        let immutable = map.key(3)?.bytes_max(limit)?.to_vec();
        let selection = map.key(4)?.bytes_max(limit)?.to_vec();
        let visibility = map.key(5)?.bytes_max(limit)?.to_vec();
        let epoch = map.key(6)?.bytes_max(limit)?.to_vec();
        let expiry = map.key(7)?.bytes_max(limit)?.to_vec();
        let grants = map.key(8)?.bytes_max(limit)?.to_vec();
        let witness = map.key(9)?.bytes_max(limit)?.to_vec();
        let bindings = map
            .key(10)?
            .array(8)?
            .collect(|reader| Ok(reader.bytes_max(aead::OVERHEAD)?.to_vec()))?;
        let visibility_tip = map.key(11)?.option(Digest::decode)?;
        map.end()?;
        if [
            &generation,
            &immutable,
            &selection,
            &visibility,
            &epoch,
            &expiry,
            &grants,
            &witness,
        ]
        .iter()
        .any(|cell| !aead::is_well_formed(cell))
        {
            return Err(codec::CodecError::Invalid(
                "Head cell is not a current AEAD envelope",
            ));
        }
        if bindings.len() != 8
            || bindings
                .iter()
                .any(|binding| !aead::is_well_formed(binding))
        {
            return Err(codec::CodecError::Invalid(
                "Head manifest binding set is malformed",
            ));
        }
        Ok(Self {
            selected_heads,
            visibility_tip,
            generation,
            immutable,
            selection,
            visibility,
            epoch,
            expiry,
            grants,
            witness,
            bindings,
        })
    }
}

/// Sealing or opening a protocol object failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ObjectError {
    /// The object exceeds the protocol's fixed size limits.
    #[error(transparent)]
    Padding(#[from] PaddingError),
    /// Authenticated decryption failed: wrong key, wrong locator, wrong header,
    /// or tampered ciphertext. The cases are deliberately not distinguished.
    #[error(transparent)]
    Aead(#[from] AeadError),
    /// The operating-system CSPRNG was unavailable while sealing.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// The decrypted frame was not a valid compression frame.
    #[error(transparent)]
    Compress(#[from] CompressError),
    /// The decrypted bytes were not a valid object of the expected type.
    #[error("decrypted object is malformed: {0}")]
    Malformed(#[from] codec::CodecError),
    /// The header names a different object type than the caller expected.
    #[error("expected a {expected} object, found a {found} object")]
    WrongKind {
        /// What the caller asked for.
        expected: ObjectKind,
        /// What the header declared.
        found: ObjectKind,
    },
}

/// Derives the key that seals one specific object.
///
/// The inputs are exactly what a reader already knows *before* decrypting: the
/// content epoch key from its capability, the object's cleartext header, and the
/// address it fetched from. Nothing inside the ciphertext is needed to derive the
/// key that opens it, which is what makes the whole scheme walkable.
///
/// Because `(kind, key_epoch, discriminator, locator)` is unique to one object
/// version, the derived key is too. The randomized committing AEAD additionally
/// emits a fresh nonce for every seal.
pub fn object_key(
    epoch_key: &SymmetricKey,
    header: &ObjectHeader,
    locator: Locator,
) -> SymmetricKey {
    let label: &[u8] = match header.kind {
        ObjectKind::Head => crate::labels::HEAD_KEY,
        ObjectKind::Revision => crate::labels::REVISION_KEY,
        ObjectKind::Attachment => crate::labels::ATTACHMENT_KEY,
        ObjectKind::Visibility => crate::labels::VISIBILITY_KEY,
        ObjectKind::CatalogSlot => crate::labels::CATALOG_OBJECT_KEY,
        ObjectKind::GrantEnvelope => crate::labels::GRANT_ENVELOPE_KEY,
        ObjectKind::HeadTransition => crate::labels::HEAD_TRANSITION_KEY,
        ObjectKind::HeadAuthorization => crate::labels::HEAD_AUTHORIZATION_KEY,
    };
    crate::crypto::kdf::derive::<32>(
        epoch_key,
        &[
            label,
            &header.kind.code().to_be_bytes(),
            locator.as_bytes(),
            header.discriminator.as_bytes(),
        ],
    )
}

fn head_cell_key(locator_key: &LocatorKey, locator: Locator, cell: u8) -> SymmetricKey {
    let root = SymmetricKey::new(*locator_key.expose());
    kdf::derive::<32>(
        &root,
        &[crate::labels::HEAD_CELL_KEY, locator.as_bytes(), &[cell]],
    )
}

fn head_cell_aad(locator: Locator, cell: u8) -> Vec<u8> {
    let mut writer = Writer::with_capacity(64);
    let mut map = writer.map(3);
    map.key(1).bytes(crate::labels::HEAD_CELL_AAD);
    locator.encode(map.key(2));
    map.key(3).uint(u64::from(cell));
    map.finish();
    writer.into_vec()
}

fn head_binding_key(locator_key: &LocatorKey, locator: Locator, cell: u8) -> SymmetricKey {
    let root = SymmetricKey::new(*locator_key.expose());
    kdf::derive::<32>(
        &root,
        &[
            crate::labels::HEAD_CELL_BINDING_KEY,
            locator.as_bytes(),
            &[cell],
        ],
    )
}

fn head_binding_aad(locator: Locator, cell: u8, manifest: Digest) -> Vec<u8> {
    let mut writer = Writer::with_capacity(96);
    let mut map = writer.map(4);
    map.key(1).bytes(crate::labels::HEAD_CELL_BINDING_AAD);
    locator.encode(map.key(2));
    map.key(3).uint(u64::from(cell));
    manifest.encode(map.key(4));
    map.finish();
    writer.into_vec()
}

const HEAD_CELL_IDS: [u8; 8] = [8, 1, 2, 3, 4, 5, 6, 7];

fn bind_head_cells(
    cells: &mut HeadCiphertexts,
    locator_key: &LocatorKey,
    locator: Locator,
    manifest: &HeadManifest,
) -> Result<(), ObjectError> {
    let commitment = manifest.commitment();
    cells.bindings.clear();
    for cell in HEAD_CELL_IDS {
        cells.bindings.push(aead::seal(
            &head_binding_key(locator_key, locator, cell),
            &head_binding_aad(locator, cell, commitment),
            &[],
        )?);
    }
    Ok(())
}

fn verify_head_bindings(
    cells: &HeadCiphertexts,
    locator_key: &LocatorKey,
    locator: Locator,
    manifest: &HeadManifest,
) -> Result<(), ObjectError> {
    if cells.bindings.len() != HEAD_CELL_IDS.len() {
        return Err(codec::CodecError::Invalid("Head manifest binding count mismatch").into());
    }
    let commitment = manifest.commitment();
    for (binding, cell) in cells.bindings.iter().zip(HEAD_CELL_IDS) {
        let plaintext = aead::open(
            &head_binding_key(locator_key, locator, cell),
            &head_binding_aad(locator, cell, commitment),
            binding,
        )?;
        if !plaintext.is_empty() {
            return Err(codec::CodecError::Invalid("Head manifest binding carries data").into());
        }
    }
    Ok(())
}

fn seal_head_cell(
    locator_key: &LocatorKey,
    locator: Locator,
    cell: u8,
    plaintext: &[u8],
    profile: Profile,
    floor: usize,
) -> Result<Vec<u8>, ObjectError> {
    let framed = compress::compress(plaintext);
    let padded = padding::pad_with_floor(profile, &framed, floor.saturating_sub(aead::OVERHEAD))?;
    Ok(aead::seal(
        &head_cell_key(locator_key, locator, cell),
        &head_cell_aad(locator, cell),
        &padded,
    )?)
}

fn open_head_cell(
    locator_key: &LocatorKey,
    locator: Locator,
    cell: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, ObjectError> {
    let padded = aead::open(
        &head_cell_key(locator_key, locator, cell),
        &head_cell_aad(locator, cell),
        ciphertext,
    )?;
    let framed = padding::unpad(&padded)?;
    Ok(compress::decompress(framed)?)
}

fn head_plaintexts(head: &HeadState) -> [Vec<u8>; 7] {
    let immutable = {
        let mut writer = Writer::with_capacity(96);
        let mut map = writer.map(4);
        head.version.encode(map.key(1));
        map.key(2).uint(u64::from(head.attribution.code()));
        head.padding.encode(map.key(3));
        head.absolute_max_expiry.encode(map.key(4));
        map.finish();
        writer.into_vec()
    };
    let selection = {
        let mut writer = Writer::with_capacity(head.heads.len().saturating_mul(34));
        let mut list = writer.array(head.heads.len());
        for selected in &head.heads {
            selected.encode(list.item());
        }
        list.finish();
        writer.into_vec()
    };
    let visibility = {
        let mut writer = Writer::with_capacity(40);
        match head.visibility_tip {
            None => writer.null(),
            Some(tip) => tip.encode(&mut writer),
        }
        writer.into_vec()
    };
    let epoch = {
        let mut writer = Writer::with_capacity(256);
        let mut map = writer.map(3);
        map.key(1).uint(u64::from(head.key_epoch));
        match &head.cutover {
            None => map.key(2).null(),
            Some(cutover) => cutover.encode(map.key(2)),
        }
        map.key(3).uint(head.selection_lineage);
        map.finish();
        writer.into_vec()
    };
    let expiry = head.expiry.to_canonical();
    let grants = {
        // This encrypted list is a private cache for direct Head opening. The
        // fetched Drop path replaces it from the clear canonical ACL committed
        // by HeadManifest::authority_commitment; it is never an authority source.
        let mut writer = Writer::with_capacity(272);
        let mut map = writer.map(3);
        let mut list = map.key(1).array(head.grants.len());
        for grant in &head.grants {
            grant.encode(list.item());
        }
        list.finish();
        map.key(2).uint(head.policy_epoch);
        map.key(3).uint(head.revocation_epoch);
        map.finish();
        writer.into_vec()
    };
    let witness = {
        let mut writer = Writer::with_capacity(256);
        let mut receipts = writer.array(head.witnesses.len());
        for receipt in &head.witnesses {
            receipt.encode(receipts.item());
        }
        receipts.finish();
        writer.into_vec()
    };
    [
        immutable, selection, visibility, epoch, expiry, grants, witness,
    ]
}

/// Seals every independently authorized cell of a newly created Head.
pub fn seal_head(
    locator: Locator,
    locator_key: &LocatorKey,
    scope: DropScope,
    head: &HeadState,
    signer: &SigningKey,
    authorizer: GrantId,
) -> Result<SealedObject, ObjectError> {
    head.validate()
        .map_err(|_| codec::CodecError::Invalid("invalid Head state"))?;
    if head.generation != 1 {
        return Err(codec::CodecError::Invalid("a new Head must begin at generation one").into());
    }
    let plaintexts = head_plaintexts(head);
    let mut generation = Writer::with_capacity(9);
    generation.uint(head.generation);
    let mut cells = HeadCiphertexts {
        selected_heads: head.heads.clone(),
        visibility_tip: head.visibility_tip,
        generation: seal_head_cell(
            locator_key,
            locator,
            8,
            &generation.into_vec(),
            head.padding,
            0,
        )?,
        immutable: seal_head_cell(locator_key, locator, 1, &plaintexts[0], head.padding, 0)?,
        selection: seal_head_cell(locator_key, locator, 2, &plaintexts[1], head.padding, 0)?,
        visibility: seal_head_cell(locator_key, locator, 3, &plaintexts[2], head.padding, 0)?,
        epoch: seal_head_cell(locator_key, locator, 4, &plaintexts[3], head.padding, 0)?,
        expiry: seal_head_cell(locator_key, locator, 5, &plaintexts[4], head.padding, 0)?,
        grants: seal_head_cell(locator_key, locator, 6, &plaintexts[5], head.padding, 0)?,
        witness: seal_head_cell(locator_key, locator, 7, &plaintexts[6], head.padding, 0)?,
        bindings: Vec::with_capacity(8),
    };
    let manifest = cells.sign_manifest(
        scope,
        head.version,
        head.attribution,
        head.generation,
        None,
        HeadChange::Genesis,
        RequestNonce::random()?,
        head.witness_anchor,
        head.key_epoch,
        head.selection_lineage,
        head.policy_epoch,
        head.revocation_epoch,
        head.expiry,
        head.absolute_max_expiry,
        head.transition,
        head.authorization,
        head.authority_commitment(),
        authorizer,
        signer,
    );
    bind_head_cells(&mut cells, locator_key, locator, &manifest)?;
    let header = ObjectHeader::new(
        head.version,
        ObjectKind::Head,
        head.key_epoch,
        Discriminator::from_generation(head.generation),
    )
    .with_head_manifest(manifest);
    Ok(SealedObject {
        header,
        ciphertext: cells.to_canonical(),
    })
}

fn unchanged_except(before: &HeadState, after: &HeadState, change: HeadChange) -> bool {
    before.version == after.version
        && before.attribution == after.attribution
        && before.padding == after.padding
        && before.absolute_max_expiry == after.absolute_max_expiry
        && (matches!(
            change,
            HeadChange::Selection
                | HeadChange::EpochCutover
                | HeadChange::Repair
                | HeadChange::HistoricalImport
        ) || before.heads == after.heads)
        && (matches!(
            change,
            HeadChange::Visibility | HeadChange::Repair | HeadChange::HistoricalImport
        ) || before.visibility_tip == after.visibility_tip)
        && (matches!(
            change,
            HeadChange::Selection
                | HeadChange::Visibility
                | HeadChange::EpochCutover
                | HeadChange::Repair
                | HeadChange::HistoricalImport
        ) || before.transition == after.transition)
        && (matches!(
            change,
            HeadChange::EpochCutover | HeadChange::HistoricalImport
        ) || (before.key_epoch == after.key_epoch
            && (change == HeadChange::Repair || before.cutover == after.cutover)))
        && (matches!(change, HeadChange::EpochCutover | HeadChange::Repair)
            || before.selection_lineage == after.selection_lineage)
        && (change == HeadChange::Expiry || before.expiry == after.expiry)
        && (change == HeadChange::Grants || before.grants == after.grants)
        && (change == HeadChange::Grants
            || (before.policy_epoch == after.policy_epoch
                && before.revocation_epoch == after.revocation_epoch))
        && (change == HeadChange::Witness
            || (before.witnesses == after.witnesses
                && before.witness_anchor == after.witness_anchor))
}

/// Replaces exactly one encrypted Head cell and carries every other ciphertext
/// forward byte-for-byte.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "a Head transition deliberately validates and binds its complete aggregate state"
)]
pub fn reseal_head(
    locator: Locator,
    locator_key: &LocatorKey,
    previous_sealed: &SealedObject,
    previous: &HeadState,
    next: &HeadState,
    change: HeadChange,
    signer: &SigningKey,
    authorizer: GrantId,
) -> Result<SealedObject, ObjectError> {
    next.validate()
        .map_err(|_| codec::CodecError::Invalid("invalid Head state"))?;
    if change == HeadChange::Genesis
        || next.generation != previous.generation.saturating_add(1)
        || next.authorization.is_none()
        || !unchanged_except(previous, next, change)
    {
        return Err(
            codec::CodecError::Invalid("Head transition changes an unauthorized cell").into(),
        );
    }
    let mut cells = HeadCiphertexts::from_canonical(&previous_sealed.ciphertext)?;
    let Some(previous_manifest) = previous_sealed.header.head_manifest else {
        return Err(codec::CodecError::Invalid("previous Head has no signed manifest").into());
    };
    if previous_sealed.header.kind != ObjectKind::Head
        || !previous_manifest.verify()
        || !cells.matches_manifest(&previous_manifest)
        || cells.selected_heads != previous.heads
        || (change == HeadChange::Witness
            && (next.witness_anchor != Some(previous_manifest.commitment())
                || next.witnesses.is_empty()
                || next.witnesses.iter().any(|receipt| {
                    receipt.manifest_generation != previous_manifest.generation
                        || receipt.manifest_digest != previous_manifest.commitment()
                })))
    {
        return Err(codec::CodecError::Invalid("previous Head cell layout is inconsistent").into());
    }
    if change == HeadChange::EpochCutover
        && next.cutover.as_ref().is_none_or(|cutover| {
            cutover.parent_manifest != previous_manifest.commitment()
                || cutover.parent_generation != previous.generation
                || cutover.previous_heads != previous.heads
                || cutover.visibility_floor != previous.visibility_tip
                || cutover.new_epoch != previous.key_epoch.saturating_add(1)
                || cutover.new_epoch != next.key_epoch
                || next.selection_lineage != previous.selection_lineage.saturating_add(1)
                || next.heads != [cutover.snapshot]
        })
    {
        return Err(codec::CodecError::Invalid("invalid rotation cutover transition").into());
    }
    if change == HeadChange::Repair
        && next.cutover.as_ref().is_none_or(|cutover| {
            cutover.snapshot != next.heads[0]
                || cutover.history_floor != next.heads[0]
                || cutover.previous_heads != previous.heads
                || cutover.visibility_floor.is_some()
                || !cutover.visibility_snapshot.is_empty()
                || cutover.parent_manifest != previous_manifest.commitment()
                || cutover.parent_generation != previous.generation
                || cutover.new_epoch != previous.key_epoch
                || next.selection_lineage != previous.selection_lineage.saturating_add(1)
                || cutover.prior_history != PriorHistoryPolicy::Quarantined
                || next.visibility_tip.is_some()
        })
    {
        return Err(codec::CodecError::Invalid("invalid repair cutover transition").into());
    }
    if change == HeadChange::HistoricalImport
        && next.cutover.as_ref().is_none_or(|cutover| {
            cutover.snapshot != next.heads[0]
                || cutover.history_floor != next.heads[0]
                || cutover.previous_heads != previous.heads
                || cutover.visibility_floor.is_some()
                || !cutover.visibility_snapshot.is_empty()
                || cutover.parent_manifest != previous_manifest.commitment()
                || cutover.parent_generation != previous.generation
                || cutover.new_epoch != previous.key_epoch
                || next.key_epoch != previous.key_epoch
                || next.selection_lineage != previous.selection_lineage
                || cutover.prior_history != PriorHistoryPolicy::Quarantined
                || next.visibility_tip.is_some()
        })
    {
        return Err(
            codec::CodecError::Invalid("invalid historical-import cutover transition").into(),
        );
    }
    let plaintexts = head_plaintexts(next);
    let mut generation = Writer::with_capacity(9);
    generation.uint(next.generation);
    cells.generation = seal_head_cell(
        locator_key,
        locator,
        8,
        &generation.into_vec(),
        next.padding,
        cells.generation.len(),
    )?;
    match change {
        HeadChange::Genesis => unreachable!("genesis was rejected above"),
        HeadChange::Selection => {
            cells.selected_heads.clone_from(&next.heads);
            cells.selection = seal_head_cell(
                locator_key,
                locator,
                2,
                &plaintexts[1],
                next.padding,
                cells.selection.len(),
            )?;
        }
        HeadChange::Repair | HeadChange::HistoricalImport => {
            cells.selected_heads.clone_from(&next.heads);
            cells.selection = seal_head_cell(
                locator_key,
                locator,
                2,
                &plaintexts[1],
                next.padding,
                cells.selection.len(),
            )?;
            cells.visibility_tip = next.visibility_tip;
            cells.visibility = seal_head_cell(
                locator_key,
                locator,
                3,
                &plaintexts[2],
                next.padding,
                cells.visibility.len(),
            )?;
            cells.epoch = seal_head_cell(
                locator_key,
                locator,
                4,
                &plaintexts[3],
                next.padding,
                cells.epoch.len(),
            )?;
        }
        HeadChange::Visibility => {
            cells.visibility_tip = next.visibility_tip;
            cells.visibility = seal_head_cell(
                locator_key,
                locator,
                3,
                &plaintexts[2],
                next.padding,
                cells.visibility.len(),
            )?;
        }
        HeadChange::EpochCutover => {
            cells.selected_heads.clone_from(&next.heads);
            cells.selection = seal_head_cell(
                locator_key,
                locator,
                2,
                &plaintexts[1],
                next.padding,
                cells.selection.len(),
            )?;
            cells.epoch = seal_head_cell(
                locator_key,
                locator,
                4,
                &plaintexts[3],
                next.padding,
                cells.epoch.len(),
            )?;
        }
        HeadChange::Expiry => {
            cells.expiry = seal_head_cell(
                locator_key,
                locator,
                5,
                &plaintexts[4],
                next.padding,
                cells.expiry.len(),
            )?;
        }
        HeadChange::Grants => {
            cells.grants = seal_head_cell(
                locator_key,
                locator,
                6,
                &plaintexts[5],
                next.padding,
                cells.grants.len(),
            )?;
        }
        HeadChange::Witness => {
            cells.witness = seal_head_cell(
                locator_key,
                locator,
                7,
                &plaintexts[6],
                next.padding,
                cells.witness.len(),
            )?;
        }
    }
    let manifest = cells.sign_manifest(
        previous_manifest.scope,
        next.version,
        next.attribution,
        next.generation,
        Some(previous_manifest.commitment()),
        change,
        RequestNonce::random()?,
        next.witness_anchor,
        next.key_epoch,
        next.selection_lineage,
        next.policy_epoch,
        next.revocation_epoch,
        next.expiry,
        next.absolute_max_expiry,
        next.transition,
        next.authorization,
        next.authority_commitment(),
        authorizer,
        signer,
    );
    bind_head_cells(&mut cells, locator_key, locator, &manifest)?;
    let header = ObjectHeader::new(
        next.version,
        ObjectKind::Head,
        next.key_epoch,
        Discriminator::from_generation(next.generation),
    )
    .with_head_manifest(manifest);
    Ok(SealedObject {
        header,
        ciphertext: cells.to_canonical(),
    })
}

/// Opens and validates every semantic cell of a Head.
#[expect(
    clippy::too_many_lines,
    reason = "the complete Head must be validated in one fail-closed opening path"
)]
pub fn open_head(
    sealed: &SealedObject,
    locator: Locator,
    locator_key: &LocatorKey,
    expected_scope: DropScope,
) -> Result<HeadState, ObjectError> {
    if sealed.header.kind != ObjectKind::Head {
        return Err(ObjectError::WrongKind {
            expected: ObjectKind::Head,
            found: sealed.header.kind,
        });
    }
    let cells = HeadCiphertexts::from_canonical(&sealed.ciphertext)?;
    let Some(manifest) = sealed.header.head_manifest else {
        return Err(codec::CodecError::Invalid("Head has no signed manifest").into());
    };
    if manifest.scope != expected_scope || !manifest.verify() || !cells.matches_manifest(&manifest)
    {
        return Err(codec::CodecError::Invalid("Head cell manifest mismatch").into());
    }
    verify_head_bindings(&cells, locator_key, locator, &manifest)?;

    let generation = open_head_cell(locator_key, locator, 8, &cells.generation)?;
    let mut reader = Reader::new(&generation);
    let generation = reader.uint()?;
    reader.finish()?;

    let immutable = open_head_cell(locator_key, locator, 1, &cells.immutable)?;
    let mut reader = Reader::new(&immutable);
    let mut map = reader.map()?;
    let version = Version::decode(map.key(1)?)?;
    let attribution = AttributionMode::from_code(map.key(2)?.u16()?)
        .ok_or(codec::CodecError::Invalid("unknown attribution mode"))?;
    let profile = Profile::decode(map.key(3)?)?;
    let absolute_max_expiry = crate::time::Timestamp::decode(map.key(4)?)?;
    map.end()?;
    reader.finish()?;

    let selection = open_head_cell(locator_key, locator, 2, &cells.selection)?;
    let mut reader = Reader::new(&selection);
    let heads = reader.array(head::MAX_HEADS)?.collect(Digest::decode)?;
    reader.finish()?;

    let visibility = open_head_cell(locator_key, locator, 3, &cells.visibility)?;
    let mut reader = Reader::new(&visibility);
    let visibility_tip = reader.option(Digest::decode)?;
    reader.finish()?;

    let epoch = open_head_cell(locator_key, locator, 4, &cells.epoch)?;
    let mut reader = Reader::new(&epoch);
    let mut epoch_map = reader.map()?;
    let key_epoch = epoch_map.key(1)?.u32()?;
    let cutover = epoch_map.key(2)?.option(head::EpochCutover::decode)?;
    let selection_lineage = epoch_map.key(3)?.uint()?;
    epoch_map.end()?;
    reader.finish()?;

    let expiry = open_head_cell(locator_key, locator, 5, &cells.expiry)?;
    let expiry = crate::time::Timestamp::from_canonical(&expiry)?;

    let grants = open_head_cell(locator_key, locator, 6, &cells.grants)?;
    let mut reader = Reader::new(&grants);
    let mut grant_map = reader.map()?;
    let grants = grant_map
        .key(1)?
        .array(grant::MAX_GRANTS)?
        .collect(GrantRecord::decode)?;
    let policy_epoch = grant_map.key(2)?.uint()?;
    let revocation_epoch = grant_map.key(3)?.uint()?;
    grant_map.end()?;
    reader.finish()?;

    let witness = open_head_cell(locator_key, locator, 7, &cells.witness)?;
    let mut reader = Reader::new(&witness);
    let witnesses = reader
        .array(head::MAX_WITNESSES)?
        .collect(WitnessCheckpoint::decode)?;
    reader.finish()?;

    let header_generation =
        sealed
            .header
            .discriminator
            .generation()
            .ok_or(codec::CodecError::Invalid(
                "invalid Head generation discriminator",
            ))?;
    let head = HeadState {
        version,
        generation,
        heads,
        visibility_tip,
        transition: manifest.transition,
        authorization: manifest.authorization,
        key_epoch,
        selection_lineage,
        policy_epoch,
        revocation_epoch,
        cutover,
        attribution,
        padding: profile,
        expiry,
        absolute_max_expiry,
        grants,
        witnesses,
        witness_anchor: manifest.witness_anchor,
    };
    if generation != header_generation
        || head.version != sealed.header.version
        || head.key_epoch != sealed.header.key_epoch
        || head.heads != cells.selected_heads
        || manifest.version != head.version
        || manifest.attribution != head.attribution
        || manifest.generation != head.generation
        || manifest.key_epoch != head.key_epoch
        || manifest.selection_lineage != head.selection_lineage
        || manifest.policy_epoch != head.policy_epoch
        || manifest.revocation_epoch != head.revocation_epoch
        || manifest.effective_expiry != head.expiry
        || manifest.absolute_max_expiry != head.absolute_max_expiry
        || manifest.witness_anchor != head.witness_anchor
        || manifest.transition != head.transition
        || manifest.authorization != head.authorization
        || cells.visibility_tip != head.visibility_tip
        || head.cutover.as_ref().is_some_and(|cutover| {
            cutover.parent_generation >= head.generation
                || (cutover.parent_generation.saturating_add(1) == head.generation
                    && manifest.previous != Some(cutover.parent_manifest))
        })
        || (manifest.change == HeadChange::Witness
            && (manifest.witness_anchor != manifest.previous
                || head.witnesses.iter().any(|receipt| {
                    receipt.manifest_generation.saturating_add(1) != manifest.generation
                })))
    {
        return Err(
            codec::CodecError::Invalid("Head clear metadata does not match its cells").into(),
        );
    }
    head.validate()
        .map_err(|_| codec::CodecError::Invalid("invalid Head state"))?;
    Ok(head)
}

/// Encodes a public immutable Head-transition certificate.
///
/// The certificate contains no content key or plaintext. Keeping its opaque DAG
/// relation public lets the content-blind store enforce it. Authenticity comes
/// from the exact child-create request and the signed Head-manifest commitment.
pub fn seal_transition(
    header: ObjectHeader,
    locator: Locator,
    locator_key: &LocatorKey,
    transition: &HeadTransition,
) -> Result<SealedObject, ObjectError> {
    transition
        .validate()
        .map_err(|_| codec::CodecError::Invalid("invalid Head-transition certificate"))?;
    if header.kind != ObjectKind::HeadTransition
        || header.version != transition.version
        || header.head_manifest.is_some()
        || header.child_context.as_ref().is_none_or(|context| {
            context.scope != transition.scope
                || context.head_manifest != transition.predecessor_manifest
                || context.head_generation != transition.predecessor_generation
                || context.grant_id != transition.grant_id
                || context.grant_commitment != transition.grant_commitment
        })
        || locator_key.transition(transition.commitment()) != locator
    {
        return Err(codec::CodecError::Invalid("Head-transition context mismatch").into());
    }
    Ok(SealedObject {
        header,
        ciphertext: transition.to_canonical(),
    })
}

/// Opens and content-address verifies an immutable Head-transition certificate.
pub fn open_transition(
    sealed: &SealedObject,
    locator: Locator,
    locator_key: &LocatorKey,
    expected: TransitionRef,
    expected_scope: DropScope,
) -> Result<HeadTransition, ObjectError> {
    if sealed.header.kind != ObjectKind::HeadTransition {
        return Err(ObjectError::WrongKind {
            expected: ObjectKind::HeadTransition,
            found: sealed.header.kind,
        });
    }
    let transition = HeadTransition::from_canonical(&sealed.ciphertext)?;
    if transition.scope != expected_scope
        || transition.commitment() != expected.commitment
        || locator != expected.locator
        || locator_key.transition(transition.commitment()) != locator
        || sealed.header.version != transition.version
        || sealed.header.child_context.as_ref().is_none_or(|context| {
            context.scope != transition.scope
                || context.head_manifest != transition.predecessor_manifest
                || context.head_generation != transition.predecessor_generation
                || context.grant_id != transition.grant_id
                || context.grant_commitment != transition.grant_commitment
        })
    {
        return Err(codec::CodecError::Invalid("Head-transition commitment mismatch").into());
    }
    Ok(transition)
}

/// Encodes a signed proof-carrying Head authorization.
pub fn seal_authorization(
    header: ObjectHeader,
    locator: Locator,
    locator_key: &LocatorKey,
    authorization: &HeadAuthorization,
) -> Result<SealedObject, ObjectError> {
    let Some(reference) = authorization.successor.authorization else {
        return Err(codec::CodecError::Invalid("successor has no authorization reference").into());
    };
    if header.kind != ObjectKind::HeadAuthorization
        || header.version != authorization.intent.version
        || header.key_epoch != authorization.intent.successor_key_epoch
        || header.head_manifest.is_some()
        || header.child_context.as_ref().is_none_or(|context| {
            context.scope != authorization.intent.scope
                || context.head_manifest != authorization.intent.predecessor_manifest
                || context.head_generation != authorization.intent.predecessor_generation
                || context.grant_id != authorization.intent.authorizer
        })
        || locator_key.authorization(authorization.intent.commitment()) != locator
        || reference.locator != locator
        || !authorization.verify(reference)
    {
        return Err(codec::CodecError::Invalid("Head-authorization context mismatch").into());
    }
    Ok(SealedObject {
        header,
        ciphertext: authorization.to_canonical(),
    })
}

/// Opens and independently verifies a proof-carrying Head authorization.
pub fn open_authorization(
    sealed: &SealedObject,
    locator: Locator,
    locator_key: &LocatorKey,
    expected: AuthorizationRef,
    expected_scope: DropScope,
) -> Result<HeadAuthorization, ObjectError> {
    if sealed.header.kind != ObjectKind::HeadAuthorization {
        return Err(ObjectError::WrongKind {
            expected: ObjectKind::HeadAuthorization,
            found: sealed.header.kind,
        });
    }
    let authorization = HeadAuthorization::from_canonical(&sealed.ciphertext)?;
    if authorization.intent.scope != expected_scope
        || locator != expected.locator
        || locator_key.authorization(authorization.intent.commitment()) != locator
        || sealed.header.version != authorization.intent.version
        || sealed.header.key_epoch != authorization.intent.successor_key_epoch
        || sealed.header.child_context.as_ref().is_none_or(|context| {
            context.scope != authorization.intent.scope
                || context.head_manifest != authorization.intent.predecessor_manifest
                || context.head_generation != authorization.intent.predecessor_generation
                || context.grant_id != authorization.intent.authorizer
        })
        || !authorization.verify(expected)
    {
        return Err(codec::CodecError::Invalid("Head-authorization proof mismatch").into());
    }
    Ok(authorization)
}

/// Encodes a complete countersigned Grant as public immutable evidence.
///
/// The wrapped capabilities remain HPKE ciphertext; publishing the envelope
/// exposes only the policy and signatures the content-blind service must
/// validate before it changes a Drop's authority set.
pub fn seal_grant_envelope(
    header: ObjectHeader,
    locator: Locator,
    locator_key: &LocatorKey,
    grant: &Grant,
) -> Result<SealedObject, ObjectError> {
    let TargetScope::Drop(scope) = grant.offer.target;
    if header.kind != ObjectKind::GrantEnvelope
        || header.version != grant.offer.version
        || header.key_epoch != grant.offer.content_key_epoch
        || header.head_manifest.is_some()
        || header
            .child_context
            .as_ref()
            .is_none_or(|context| context.scope != scope)
        || locator_key.grant(grant.hash()) != locator
    {
        return Err(codec::CodecError::Invalid("Grant-envelope context mismatch").into());
    }
    Ok(SealedObject {
        header,
        ciphertext: grant.to_canonical(),
    })
}

/// Opens and content-address verifies complete immutable Grant evidence.
pub fn open_grant_envelope(
    sealed: &SealedObject,
    locator: Locator,
    locator_key: &LocatorKey,
    expected_scope: DropScope,
) -> Result<Grant, ObjectError> {
    if sealed.header.kind != ObjectKind::GrantEnvelope {
        return Err(ObjectError::WrongKind {
            expected: ObjectKind::GrantEnvelope,
            found: sealed.header.kind,
        });
    }
    let grant = Grant::from_canonical(&sealed.ciphertext)?;
    if grant.offer.target != TargetScope::Drop(expected_scope)
        || sealed.header.version != grant.offer.version
        || sealed.header.key_epoch != grant.offer.content_key_epoch
        || sealed.header.head_manifest.is_some()
        || sealed
            .header
            .child_context
            .as_ref()
            .is_none_or(|context| context.scope != expected_scope)
        || locator_key.grant(grant.hash()) != locator
    {
        return Err(codec::CodecError::Invalid("Grant-envelope commitment mismatch").into());
    }
    Ok(grant)
}

/// Seals `value` at `locator` under the content epoch key.
///
/// `floor` implements the non-shrinking rule of §6.2.7: pass the previous
/// object's [`SealedObject::stored_len`] when a transition must not disclose that
/// content became shorter. It is a *stored* length, so the fixed AEAD expansion
/// is removed before it is compared against a padding class; passing the value a
/// caller actually has is less error-prone than requiring them to subtract it.
fn seal_bytes(
    header: ObjectHeader,
    locator: Locator,
    epoch_key: &SymmetricKey,
    profile: Profile,
    floor: usize,
    plaintext: &[u8],
) -> Result<SealedObject, ObjectError> {
    let framed = compress::compress(plaintext);
    let padding_floor = floor.saturating_sub(aead::OVERHEAD);
    let padded = padding::pad_with_floor(profile, &framed, padding_floor)?;
    let key = object_key(epoch_key, &header, locator);
    let aad = header.associated_data(locator);
    Ok(SealedObject {
        header,
        ciphertext: aead::seal(&key, &aad, &padded)?,
    })
}

/// Seals a non-history value that has no dedicated public semantic envelope.
pub fn seal<T: Encode>(
    header: ObjectHeader,
    locator: Locator,
    epoch_key: &SymmetricKey,
    profile: Profile,
    floor: usize,
    value: &T,
) -> Result<SealedObject, ObjectError> {
    if matches!(
        header.kind,
        ObjectKind::Head
            | ObjectKind::Revision
            | ObjectKind::Visibility
            | ObjectKind::HeadTransition
            | ObjectKind::HeadAuthorization
            | ObjectKind::GrantEnvelope
    ) {
        return Err(
            codec::CodecError::Invalid("this object kind requires dedicated sealing").into(),
        );
    }
    seal_bytes(
        header,
        locator,
        epoch_key,
        profile,
        floor,
        &value.to_canonical(),
    )
}

/// Seals revision content under one authoritative public semantic envelope.
pub fn seal_revision(
    header: ObjectHeader,
    locator: Locator,
    epoch_key: &SymmetricKey,
    profile: Profile,
    floor: usize,
    revision: &Revision,
) -> Result<SealedObject, ObjectError> {
    let context = header
        .child_context
        .as_ref()
        .ok_or(codec::CodecError::Invalid(
            "revision has no public semantic envelope",
        ))?;
    let Some(ChildSemantic::Revision { revision_id, .. }) = context.semantic.as_ref() else {
        return Err(codec::CodecError::Invalid("revision semantic kind mismatch").into());
    };
    if header.kind != ObjectKind::Revision
        || header.version != revision.body.version
        || header.key_epoch != revision.body.key_epoch
        || context
            .semantic
            .as_ref()
            .is_none_or(|semantic| semantic.selection_lineage() != revision.body.selection_lineage)
        || header.discriminator != Discriminator::from_id(revision_id.to_bytes())
        || *revision_id != revision.body.revision_id
        || context.scope != revision.body.scope
        || context.head_manifest != revision.body.parent_manifest
        || context.head_generation != revision.body.parent_generation
        || context.grant_id != revision.body.grant_id
        || context.grant_commitment != revision.body.grant_commitment
        || context
            .semantic
            .as_ref()
            .and_then(ChildSemantic::revision_parents)
            != Some(revision.body.parents.as_slice())
        || context.semantic_digest(header.version, header.kind) != Some(revision.hash())
    {
        return Err(codec::CodecError::Invalid("revision semantic envelope mismatch").into());
    }
    seal_bytes(
        header,
        locator,
        epoch_key,
        profile,
        floor,
        &revision.private_canonical(),
    )
}

/// Seals visibility content under one authoritative public semantic envelope.
pub fn seal_visibility(
    header: ObjectHeader,
    locator: Locator,
    epoch_key: &SymmetricKey,
    profile: Profile,
    floor: usize,
    event: &VisibilityEvent,
) -> Result<SealedObject, ObjectError> {
    let context = header
        .child_context
        .as_ref()
        .ok_or(codec::CodecError::Invalid(
            "visibility event has no public semantic envelope",
        ))?;
    let Some(ChildSemantic::Visibility {
        event_id,
        target,
        parent,
        ..
    }) = context.semantic.as_ref()
    else {
        return Err(codec::CodecError::Invalid("visibility semantic kind mismatch").into());
    };
    if header.kind != ObjectKind::Visibility
        || header.version != event.body.version
        || header.key_epoch != event.body.key_epoch
        || context
            .semantic
            .as_ref()
            .is_none_or(|semantic| semantic.selection_lineage() != event.body.selection_lineage)
        || header.discriminator != Discriminator::from_id(event_id.to_bytes())
        || *event_id != event.body.event_id
        || *target != event.body.target
        || *parent != event.body.parent
        || context.scope != event.body.scope
        || context.head_manifest != event.body.parent_manifest
        || context.head_generation != event.body.parent_generation
        || context.grant_id != event.body.grant_id
        || context.grant_commitment != event.body.grant_commitment
        || context.semantic_digest(header.version, header.kind) != Some(event.hash())
    {
        return Err(codec::CodecError::Invalid("visibility semantic envelope mismatch").into());
    }
    seal_bytes(
        header,
        locator,
        epoch_key,
        profile,
        floor,
        &event.private_canonical(),
    )
}

/// Opens a sealed object of the expected kind.
fn open_bytes(
    sealed: &SealedObject,
    expected: ObjectKind,
    locator: Locator,
    epoch_key: &SymmetricKey,
) -> Result<Vec<u8>, ObjectError> {
    if sealed.header.kind != expected {
        return Err(ObjectError::WrongKind {
            expected,
            found: sealed.header.kind,
        });
    }
    let key = object_key(epoch_key, &sealed.header, locator);
    let aad = sealed.header.associated_data(locator);
    let padded = aead::open(&key, &aad, &sealed.ciphertext)?;
    let framed = padding::unpad(&padded)?;
    let plaintext = compress::decompress(framed)?;
    Ok(plaintext)
}

/// Opens a non-history object that has no dedicated semantic envelope.
pub fn open<T: Decode>(
    sealed: &SealedObject,
    expected: ObjectKind,
    locator: Locator,
    epoch_key: &SymmetricKey,
) -> Result<T, ObjectError> {
    if matches!(
        expected,
        ObjectKind::Head
            | ObjectKind::Revision
            | ObjectKind::Visibility
            | ObjectKind::HeadTransition
            | ObjectKind::HeadAuthorization
            | ObjectKind::GrantEnvelope
    ) {
        return Err(
            codec::CodecError::Invalid("this object kind requires dedicated opening").into(),
        );
    }
    Ok(T::from_canonical(&open_bytes(
        sealed, expected, locator, epoch_key,
    )?)?)
}

/// Opens revision content and reconstructs all topology from its public envelope.
pub fn open_revision(
    sealed: &SealedObject,
    locator: Locator,
    epoch_key: &SymmetricKey,
) -> Result<Revision, ObjectError> {
    let context = sealed
        .header
        .child_context
        .as_ref()
        .ok_or(codec::CodecError::Invalid(
            "revision has no public semantic envelope",
        ))?;
    let Some(ChildSemantic::Revision {
        revision_id,
        parents,
        key_epoch,
        selection_lineage,
    }) = context.semantic.as_ref()
    else {
        return Err(codec::CodecError::Invalid("revision semantic kind mismatch").into());
    };
    let bytes = open_bytes(sealed, ObjectKind::Revision, locator, epoch_key)?;
    let revision = Revision::from_private_canonical(
        &bytes,
        revision::RevisionSemanticFields {
            version: sealed.header.version,
            revision_id: *revision_id,
            parents: parents.clone(),
            key_epoch: *key_epoch,
            selection_lineage: *selection_lineage,
            grant_id: context.grant_id,
            scope: context.scope,
            grant_commitment: context.grant_commitment,
            parent_manifest: context.head_manifest,
            parent_generation: context.head_generation,
        },
    )?;
    if *key_epoch != sealed.header.key_epoch
        || context.semantic_digest(sealed.header.version, sealed.header.kind)
            != Some(revision.hash())
    {
        return Err(codec::CodecError::Invalid("revision semantic digest mismatch").into());
    }
    Ok(revision)
}

/// Opens visibility content and reconstructs its target/chain from the public envelope.
pub fn open_visibility(
    sealed: &SealedObject,
    locator: Locator,
    epoch_key: &SymmetricKey,
) -> Result<VisibilityEvent, ObjectError> {
    let context = sealed
        .header
        .child_context
        .as_ref()
        .ok_or(codec::CodecError::Invalid(
            "visibility event has no public semantic envelope",
        ))?;
    let Some(ChildSemantic::Visibility {
        event_id,
        target,
        parent,
        key_epoch,
        selection_lineage,
    }) = context.semantic.as_ref()
    else {
        return Err(codec::CodecError::Invalid("visibility semantic kind mismatch").into());
    };
    let bytes = open_bytes(sealed, ObjectKind::Visibility, locator, epoch_key)?;
    let event = VisibilityEvent::from_private_canonical(
        &bytes,
        visibility::VisibilitySemanticFields {
            version: sealed.header.version,
            event_id: *event_id,
            target: *target,
            grant_id: context.grant_id,
            scope: context.scope,
            key_epoch: *key_epoch,
            selection_lineage: *selection_lineage,
            grant_commitment: context.grant_commitment,
            parent_manifest: context.head_manifest,
            parent_generation: context.head_generation,
            parent: *parent,
        },
    )?;
    if *key_epoch != sealed.header.key_epoch
        || context.semantic_digest(sealed.header.version, sealed.header.kind) != Some(event.hash())
    {
        return Err(codec::CodecError::Invalid("visibility semantic digest mismatch").into());
    }
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use crate::ids::RevisionId;
    use crate::time::{Duration, Lifetime, Timestamp};
    use crate::witness::MerkleLog;

    const TEST_SCOPE: DropScope = DropScope::from_bytes([0x33; 16]);

    fn head_signer() -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([0x44; 32]))
    }

    fn authorization(marker: u8) -> AuthorizationRef {
        AuthorizationRef {
            locator: Locator::from_bytes([marker; 32]),
            commitment: Digest::from_bytes([marker.saturating_add(1); 32]),
        }
    }

    fn header(kind: ObjectKind, epoch: u32, generation: u64) -> ObjectHeader {
        ObjectHeader::new(
            Version::CURRENT,
            kind,
            epoch,
            Discriminator::from_generation(generation),
        )
    }

    fn head() -> HeadState {
        let created = Timestamp::from_secs(1_700_000_000);
        let lifetime = Lifetime::new(created);
        let api_key = head_signer();
        HeadState::initial(
            Version::CURRENT,
            lifetime,
            created.saturating_add(Duration::from_days(30)),
            AttributionMode::Audit,
            Profile::PowerOfTwo,
            GrantRecord::root(
                api_key.verifying_key(),
                api_key.verifying_key(),
                lifetime.absolute_max_expiry(),
            ),
        )
    }

    /// A trivial encodable value, so the pipeline can be tested without a real object.
    #[derive(Debug, PartialEq, Eq)]
    struct Sample(Vec<u8>);

    impl Encode for Sample {
        fn encode(&self, writer: &mut Writer) {
            writer.bytes(&self.0);
        }
    }

    impl Decode for Sample {
        fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
            reader.bytes_max(1 << 22).map(|bytes| Self(bytes.to_vec()))
        }
    }

    #[test]
    fn seal_and_open_round_trip() {
        let key = SymmetricKey::new([1; 32]);
        let locator = Locator::from_bytes([2; 32]);
        let value = Sample(b"the quick brown fox".repeat(50));
        let sealed = seal(
            header(ObjectKind::CatalogSlot, 0, 1),
            locator,
            &key,
            Profile::Padme,
            0,
            &value,
        )
        .unwrap();
        let opened: Sample = open(&sealed, ObjectKind::CatalogSlot, locator, &key).unwrap();
        assert_eq!(opened, value);
    }

    #[test]
    fn a_wrong_locator_fails_authentication() {
        let key = SymmetricKey::new([1; 32]);
        let sealed = seal(
            header(ObjectKind::CatalogSlot, 0, 1),
            Locator::from_bytes([2; 32]),
            &key,
            Profile::PowerOfTwo,
            0,
            &Sample(b"x".to_vec()),
        )
        .unwrap();
        let result: Result<Sample, _> = open(
            &sealed,
            ObjectKind::CatalogSlot,
            Locator::from_bytes([3; 32]),
            &key,
        );
        assert!(matches!(result, Err(ObjectError::Aead(_))));
    }

    #[test]
    fn a_wrong_kind_is_refused_before_decryption() {
        let key = SymmetricKey::new([1; 32]);
        let locator = Locator::from_bytes([2; 32]);
        let sealed = seal(
            header(ObjectKind::CatalogSlot, 0, 1),
            locator,
            &key,
            Profile::PowerOfTwo,
            0,
            &Sample(vec![]),
        )
        .unwrap();
        let result: Result<Sample, _> = open(&sealed, ObjectKind::Attachment, locator, &key);
        assert_eq!(
            result.unwrap_err(),
            ObjectError::WrongKind {
                expected: ObjectKind::Attachment,
                found: ObjectKind::CatalogSlot
            }
        );
    }

    /// A replayed older generation must not decrypt as the current one.
    #[test]
    fn a_replayed_generation_fails_authentication() {
        let key = SymmetricKey::new([1; 32]);
        let locator = Locator::from_bytes([2; 32]);
        let old = seal(
            header(ObjectKind::CatalogSlot, 0, 7),
            locator,
            &key,
            Profile::PowerOfTwo,
            0,
            &Sample(vec![1]),
        )
        .unwrap();

        // The server rewrites the header to claim a newer generation.
        let forged = SealedObject {
            header: header(ObjectKind::CatalogSlot, 0, 8),
            ..old
        };
        let result: Result<Sample, _> = open(&forged, ObjectKind::CatalogSlot, locator, &key);
        assert!(matches!(result, Err(ObjectError::Aead(_))));
    }

    /// An object from a redacted epoch must not open under a different epoch key.
    #[test]
    fn a_different_epoch_header_fails_authentication() {
        let key = SymmetricKey::new([1; 32]);
        let locator = Locator::from_bytes([2; 32]);
        let sealed = seal(
            header(ObjectKind::Attachment, 3, 0),
            locator,
            &key,
            Profile::PowerOfTwo,
            0,
            &Sample(vec![9]),
        )
        .unwrap();
        let forged = SealedObject {
            header: header(ObjectKind::Attachment, 4, 0),
            ..sealed
        };
        let result: Result<Sample, _> = open(&forged, ObjectKind::Attachment, locator, &key);
        assert!(matches!(result, Err(ObjectError::Aead(_))));
    }

    /// Binary regression for the pre-v10 epoch-substitution shape: a semantic child
    /// has one epoch claim, and its enclosing header must repeat that exact
    /// value or fail canonical decoding before storage authorization.
    #[test]
    fn v10_rejects_the_pre_v10_child_epoch_substitution_shape() {
        let malformed = ObjectHeader::new(
            Version::CURRENT,
            ObjectKind::Revision,
            4,
            Discriminator::from_id([0x31; 16]),
        )
        .with_child_context(ChildContext {
            anchor: Locator::from_bytes([0x32; 32]),
            scope: TEST_SCOPE,
            head_manifest: Digest::from_bytes([0x33; 32]),
            head_generation: 8,
            grant_id: crate::ids::ROOT_GRANT_ID,
            grant_commitment: Digest::from_bytes([0x34; 32]),
            semantic: Some(
                ChildSemantic::revision(RevisionId::from_bytes([0x35; 16]), &[], 3, 7).unwrap(),
            ),
        });
        assert!(ObjectHeader::from_canonical(&malformed.to_canonical()).is_err());
    }

    #[test]
    fn stored_length_reveals_only_the_class() {
        let key = SymmetricKey::new([5; 32]);
        let locator = Locator::from_bytes([6; 32]);
        let mut lengths = std::collections::BTreeSet::new();
        for length in [0usize, 1, 100, 2000, 3500] {
            let sealed = seal(
                header(ObjectKind::Attachment, 0, 0),
                locator,
                &key,
                Profile::PowerOfTwo,
                0,
                &Sample(vec![0xAB; length]),
            )
            .unwrap();
            lengths.insert(sealed.stored_len());
        }
        assert_eq!(
            lengths.len(),
            1,
            "five distinct lengths must share one class"
        );
    }

    #[test]
    fn the_floor_prevents_a_visible_shrink() {
        let key = SymmetricKey::new([5; 32]);
        let locator = Locator::from_bytes([6; 32]);
        let large = seal(
            header(ObjectKind::Attachment, 0, 0),
            locator,
            &key,
            Profile::PowerOfTwo,
            0,
            &Sample(vec![0xAB; 100_000]),
        )
        .unwrap();
        let small = seal(
            header(ObjectKind::Attachment, 0, 1),
            locator,
            &key,
            Profile::PowerOfTwo,
            large.stored_len(),
            &Sample(vec![]),
        )
        .unwrap();
        assert_eq!(small.stored_len(), large.stored_len());
    }

    #[test]
    fn sealed_objects_round_trip_through_the_codec() {
        let key = SymmetricKey::new([1; 32]);
        let locator = Locator::from_bytes([2; 32]);
        let sealed = seal(
            ObjectHeader::new(
                Version::CURRENT,
                ObjectKind::CatalogSlot,
                2,
                Discriminator::from_id(RevisionId::from_bytes([4; 16]).to_bytes()),
            ),
            locator,
            &key,
            Profile::Padme,
            0,
            &Sample(b"payload".to_vec()),
        )
        .unwrap();
        assert_eq!(
            SealedObject::from_canonical(&sealed.to_canonical()).unwrap(),
            sealed
        );
    }

    #[test]
    fn independently_encrypted_head_cells_round_trip() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x55; 32]));
        let locator = locator_key.head();
        let head = head();
        let sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &head,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();

        assert_eq!(
            open_head(&sealed, locator, &locator_key, TEST_SCOPE).unwrap(),
            head
        );
        assert!(matches!(
            open_head(
                &sealed,
                Locator::from_bytes([0x66; 32]),
                &locator_key,
                TEST_SCOPE
            ),
            Err(ObjectError::Aead(_))
        ));

        let mut forged_generation = sealed;
        forged_generation.header.discriminator = Discriminator::from_generation(2);
        assert!(matches!(
            open_head(&forged_generation, locator, &locator_key, TEST_SCOPE),
            Err(ObjectError::Malformed(_))
        ));
    }

    #[test]
    fn a_head_transition_replaces_exactly_one_ciphertext_cell() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x57; 32]));
        let locator = locator_key.head();
        let previous = head();
        let previous_sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &previous,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let next = previous.advance(|state| {
            state.heads = vec![Digest::from_bytes([0x77; 32])];
            state.authorization = Some(authorization(0x80));
        });
        let next_sealed = reseal_head(
            locator,
            &locator_key,
            &previous_sealed,
            &previous,
            &next,
            HeadChange::Selection,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let before = HeadCiphertexts::from_canonical(&previous_sealed.ciphertext).unwrap();
        let after = HeadCiphertexts::from_canonical(&next_sealed.ciphertext).unwrap();

        assert_ne!(before.generation, after.generation);
        assert_ne!(before.selection, after.selection);
        assert_ne!(before.selected_heads, after.selected_heads);
        assert_eq!(before.immutable, after.immutable);
        assert_eq!(before.visibility, after.visibility);
        assert_eq!(before.epoch, after.epoch);
        assert_eq!(before.expiry, after.expiry);
        assert_eq!(before.grants, after.grants);
        assert_eq!(before.witness, after.witness);
        assert_eq!(
            open_head(&next_sealed, locator, &locator_key, TEST_SCOPE).unwrap(),
            next
        );
    }

    #[test]
    fn resealing_refuses_a_transition_that_changes_two_semantic_cells() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x58; 32]));
        let locator = locator_key.head();
        let previous = head();
        let previous_sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &previous,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let next = previous.advance(|state| {
            state.heads = vec![Digest::from_bytes([0x78; 32])];
            state.visibility_tip = Some(Digest::from_bytes([0x79; 32]));
            state.authorization = Some(authorization(0x81));
        });

        assert!(
            reseal_head(
                locator,
                &locator_key,
                &previous_sealed,
                &previous,
                &next,
                HeadChange::Selection,
                &head_signer(),
                crate::ids::ROOT_GRANT_ID,
            )
            .is_err()
        );
    }

    #[test]
    fn rotation_cutovers_bind_the_exact_predecessor_and_snapshot() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x68; 32]));
        let locator = locator_key.head();
        let genesis = head();
        let genesis_sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &genesis,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let previous_tip = Digest::from_bytes([0x69; 32]);
        let previous = genesis.advance(|state| {
            state.heads = vec![previous_tip];
            state.authorization = Some(authorization(0x82));
        });
        let previous_sealed = reseal_head(
            locator,
            &locator_key,
            &genesis_sealed,
            &genesis,
            &previous,
            HeadChange::Selection,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let parent_manifest = previous_sealed.header.head_manifest.unwrap().commitment();
        let snapshot = Digest::from_bytes([0x6A; 32]);
        let cutover = EpochCutover {
            snapshot,
            history_floor: snapshot,
            previous_heads: vec![previous_tip],
            visibility_floor: None,
            visibility_snapshot: Vec::new(),
            parent_manifest,
            parent_generation: previous.generation,
            new_epoch: 1,
            prior_history: PriorHistoryPolicy::RootOnly,
        };
        let next = previous.advance(|state| {
            state.heads = vec![snapshot];
            state.key_epoch = 1;
            state.selection_lineage = 1;
            state.cutover = Some(cutover.clone());
            state.authorization = Some(authorization(0x83));
        });
        let rotated = reseal_head(
            locator,
            &locator_key,
            &previous_sealed,
            &previous,
            &next,
            HeadChange::EpochCutover,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        assert_eq!(
            open_head(&rotated, locator, &locator_key, TEST_SCOPE).unwrap(),
            next,
        );

        let mut forgeries = Vec::new();
        let mut wrong = cutover.clone();
        wrong.parent_manifest = Digest::from_bytes([0x70; 32]);
        forgeries.push(wrong);
        let mut wrong = cutover.clone();
        wrong.parent_generation = previous.generation.saturating_sub(1);
        forgeries.push(wrong);
        let mut wrong = cutover.clone();
        wrong.previous_heads = vec![Digest::from_bytes([0x71; 32])];
        forgeries.push(wrong);
        let mut wrong = cutover.clone();
        wrong.visibility_floor = Some(Digest::from_bytes([0x72; 32]));
        forgeries.push(wrong);
        let mut wrong = cutover.clone();
        wrong.new_epoch = 2;
        forgeries.push(wrong);
        let mut wrong = cutover;
        wrong.history_floor = Digest::from_bytes([0x73; 32]);
        forgeries.push(wrong);

        for forged_cutover in forgeries {
            let mut forged = next.clone();
            forged.cutover = Some(forged_cutover);
            assert!(
                reseal_head(
                    locator,
                    &locator_key,
                    &previous_sealed,
                    &previous,
                    &forged,
                    HeadChange::EpochCutover,
                    &head_signer(),
                    crate::ids::ROOT_GRANT_ID,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn every_head_cell_is_authenticated_independently() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x59; 32]));
        let locator = locator_key.head();
        let sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &head(),
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();

        for index in 0..8 {
            let mut forged = sealed.clone();
            let mut cells = HeadCiphertexts::from_canonical(&forged.ciphertext).unwrap();
            let cell = match index {
                0 => &mut cells.generation,
                1 => &mut cells.immutable,
                2 => &mut cells.selection,
                3 => &mut cells.visibility,
                4 => &mut cells.epoch,
                5 => &mut cells.expiry,
                6 => &mut cells.grants,
                _ => &mut cells.witness,
            };
            *cell.last_mut().unwrap() ^= 1;
            forged.ciphertext = cells.to_canonical();
            assert!(open_head(&forged, locator, &locator_key, TEST_SCOPE).is_err());
        }
    }

    #[test]
    fn historical_head_cells_cannot_be_spliced_into_a_new_generation() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x5A; 32]));
        let locator = locator_key.head();
        let previous = head();
        let previous_sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &previous,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let next = previous.advance(|state| {
            state.expiry = Timestamp::from_secs(
                state
                    .expiry
                    .as_secs()
                    .saturating_sub(Duration::from_days(1).as_secs()),
            );
            state.authorization = Some(authorization(0x84));
        });
        let next_sealed = reseal_head(
            locator,
            &locator_key,
            &previous_sealed,
            &previous,
            &next,
            HeadChange::Expiry,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();

        let old_cells = HeadCiphertexts::from_canonical(&previous_sealed.ciphertext).unwrap();
        let mut spliced = next_sealed;
        let mut cells = HeadCiphertexts::from_canonical(&spliced.ciphertext).unwrap();
        cells.expiry = old_cells.expiry;
        spliced.ciphertext = cells.to_canonical();

        assert!(open_head(&spliced, locator, &locator_key, TEST_SCOPE).is_err());
    }

    #[test]
    fn head_manifests_are_scope_change_and_binding_sensitive() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x5B; 32]));
        let locator = locator_key.head();
        let sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &head(),
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();

        assert!(
            open_head(
                &sealed,
                locator,
                &locator_key,
                DropScope::from_bytes([0x34; 16]),
            )
            .is_err()
        );

        let mut relabelled = sealed.clone();
        relabelled.header.head_manifest.as_mut().unwrap().change = HeadChange::Selection;
        assert!(open_head(&relabelled, locator, &locator_key, TEST_SCOPE).is_err());

        // Even another valid signature over these same cells has a distinct
        // transition nonce. The per-cell bindings therefore reject a server
        // that swaps aggregate statements without possessing the locator key.
        let mut rebound = sealed;
        let cells = HeadCiphertexts::from_canonical(&rebound.ciphertext).unwrap();
        let manifest = rebound.header.head_manifest.unwrap();
        rebound.header.head_manifest = Some(cells.sign_manifest(
            manifest.scope,
            manifest.version,
            manifest.attribution,
            manifest.generation,
            manifest.previous,
            manifest.change,
            RequestNonce::from_bytes([0xEE; 16]),
            manifest.witness_anchor,
            manifest.key_epoch,
            manifest.selection_lineage,
            manifest.policy_epoch,
            manifest.revocation_epoch,
            manifest.effective_expiry,
            manifest.absolute_max_expiry,
            manifest.transition,
            manifest.authorization,
            manifest.authority_commitment,
            manifest.authorizer,
            &head_signer(),
        ));
        assert!(open_head(&rebound, locator, &locator_key, TEST_SCOPE).is_err());
    }

    #[test]
    fn witness_receipts_bind_the_exact_predecessor_manifest() {
        let locator_key = LocatorKey::from_secret(SymmetricKey::new([0x5C; 32]));
        let locator = locator_key.head();
        let previous = head();
        let previous_sealed = seal_head(
            locator,
            &locator_key,
            TEST_SCOPE,
            &previous,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        let predecessor = previous_sealed.header.head_manifest.unwrap();
        let witness = SigningKey::from_seed(&SymmetricKey::new([0x5D; 32]));
        let mut log = MerkleLog::new();
        log.append(&WitnessCheckpoint::leaf_bytes(
            predecessor.generation,
            predecessor.commitment(),
        ));
        let receipt = WitnessCheckpoint {
            manifest_generation: predecessor.generation,
            manifest_digest: predecessor.commitment(),
            leaf_index: 0,
            tree_head: log.sign(&witness, Timestamp::from_secs(1_700_000_001)),
            inclusion_proof: log.inclusion_proof(0).unwrap(),
            consistency_proof: Vec::new(),
        };
        let next = previous.advance(|state| {
            state.witnesses = vec![receipt.clone()];
            state.witness_anchor = Some(predecessor.commitment());
            state.authorization = Some(authorization(0x85));
        });
        let sealed = reseal_head(
            locator,
            &locator_key,
            &previous_sealed,
            &previous,
            &next,
            HeadChange::Witness,
            &head_signer(),
            crate::ids::ROOT_GRANT_ID,
        )
        .unwrap();
        assert_eq!(
            open_head(&sealed, locator, &locator_key, TEST_SCOPE).unwrap(),
            next
        );

        let wrong = previous.advance(|state| {
            let mut forged = receipt;
            forged.manifest_digest = Digest::from_bytes([0xEF; 32]);
            state.witnesses = vec![forged];
            state.witness_anchor = Some(Digest::from_bytes([0xEF; 32]));
            state.authorization = Some(authorization(0x86));
        });
        assert!(
            reseal_head(
                locator,
                &locator_key,
                &previous_sealed,
                &previous,
                &wrong,
                HeadChange::Witness,
                &head_signer(),
                crate::ids::ROOT_GRANT_ID,
            )
            .is_err()
        );
    }

    #[test]
    fn object_kinds_round_trip_and_declare_mutability() {
        for kind in [
            ObjectKind::Head,
            ObjectKind::Revision,
            ObjectKind::Visibility,
            ObjectKind::CatalogSlot,
            ObjectKind::Attachment,
            ObjectKind::GrantEnvelope,
        ] {
            assert_eq!(ObjectKind::from_code(kind.code()), Some(kind));
            assert_eq!(
                ObjectKind::from_canonical(&kind.to_canonical()).unwrap(),
                kind
            );
        }
        assert!(ObjectKind::Head.is_mutable());
        assert!(ObjectKind::CatalogSlot.is_mutable());
        assert!(!ObjectKind::Revision.is_mutable());
        assert!(!ObjectKind::Visibility.is_mutable());
    }
}
