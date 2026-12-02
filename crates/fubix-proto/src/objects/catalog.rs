//! The epoch-sharded Shelf catalog (§11).
//!
//! # Why not one encrypted manifest
//!
//! §11.1 is the reason this module is more complicated than it looks like it
//! should be. A single deterministic Vault locator hides the catalog's *contents*
//! but creates one stable rendezvous object: every access identifies a persistent
//! pseudonymous client, and every write to it correlates in time with a write to
//! whichever Drop it describes. Encrypting the manifest does nothing about that,
//! because the access pattern is the leak, not the plaintext.
//!
//! Sharding replaces the single object with a fixed grid of candidate slots:
//!
//! ```text
//! slot_locator[e,i] = HMAC-SHA-256(K_locator, "catalog-slot-v10"     || u64be(e) || u16be(i))
//! slot_key[e,i]     = HKDF-Expand (K_catalog, "catalog-slot-key-v10" || u64be(e) || u16be(i), 32)
//! ```
//!
//! With weekly epochs across the 180-day maximum lifetime there are
//! `ceil(180/7) = 26` live epochs, and with 256 slots per epoch,
//! `26 * 256 = 6656` candidate addresses. No stable manifest exists, and two
//! Drops created in different weeks live in unrelated address regions.
//!
//! # What this does not achieve
//!
//! §11.3 states the limit plainly and so does this module: a single server that
//! observes one recovery scan can group the candidate lookups made during that
//! scan. Sharding removes the stable manifest and improves at-rest separation; it
//! provides **no query privacy by itself**. Stronger options — downloading a whole
//! shared shard, single- or multi-server PIR, ORAM, separate catalog and blob
//! operators behind Tor or OHTTP, fixed cover schedules — are deployment choices,
//! and `A-17` requires that whichever is active be stated rather than implied.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, SymmetricKey, kdf};
use crate::ids::{DropScope, GrantId, Locator};
use crate::labels;
use crate::rights::Rights;
use crate::suite::Version;
use crate::time::{Duration, MAX_LIFETIME_SECS, Timestamp};
use crate::witness::SignedTreeHead;

/// Length of one recovery epoch: seven days.
pub const EPOCH_SECS: u64 = 7 * 24 * 3600;

/// Number of candidate slots per epoch.
pub const SLOTS_PER_EPOCH: u16 = 256;

/// Largest number of descriptors one slot may hold.
///
/// A slot is a bucket, not a single-Drop cell: several Drops created in the same
/// week can hash to the same index, and a bucket that overflows would silently
/// lose a Drop from recovery. Probe `A-12` exists to test exactly that.
pub const MAX_DESCRIPTORS_PER_SLOT: usize = 64;

/// Largest locally chosen title, in bytes.
pub const MAX_TITLE_LEN: usize = 256;
/// Largest number of locally chosen tags per descriptor.
pub const MAX_TAGS: usize = 16;
/// Largest tag length, in bytes.
pub const MAX_TAG_LEN: usize = 64;

/// The number of live recovery epochs: `ceil(MAX_LIFETIME / EPOCH)`.
pub const fn catalog_epochs() -> u64 {
    MAX_LIFETIME_SECS.div_ceil(EPOCH_SECS)
}

/// The address of one catalog slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotAddress {
    /// Absolute epoch number: whole weeks since the Unix epoch.
    ///
    /// Absolute rather than relative to any user-specific origin, so two Shelves
    /// scanning the same week query the same epoch numbers and the epoch itself
    /// carries no identifying offset.
    pub epoch: u64,
    /// Slot index within the epoch.
    pub index: u16,
}

impl SlotAddress {
    /// The epoch containing `at`.
    pub const fn epoch_of(at: Timestamp) -> u64 {
        at.as_secs() / EPOCH_SECS
    }

    /// The slot a Drop created at `created_at` belongs to.
    ///
    /// Deterministic in the Drop's scope nonce, so recovery finds it without any
    /// stored index — and pseudorandom under `K_locator`, so the server cannot
    /// predict which slot a given Drop will occupy.
    pub fn for_drop(locator_key: &SymmetricKey, scope: DropScope, created_at: Timestamp) -> Self {
        let tag = kdf::hmac_sha256(
            locator_key.expose_slice(),
            &[b"catalog-index", scope.as_bytes()],
        );
        let index = u16::from_be_bytes([tag[0], tag[1]]) % SLOTS_PER_EPOCH;
        Self {
            epoch: Self::epoch_of(created_at),
            index,
        }
    }

    /// The server-visible address of this slot, exactly as §11.2 specifies.
    pub fn locator(self, locator_key: &SymmetricKey) -> Locator {
        Locator::from_bytes(kdf::hmac_sha256(
            locator_key.expose_slice(),
            &[
                labels::CATALOG_SLOT,
                &self.epoch.to_be_bytes(),
                &self.index.to_be_bytes(),
            ],
        ))
    }

    /// The content key of this slot, exactly as §11.2 specifies.
    pub fn key(self, catalog_key: &SymmetricKey) -> SymmetricKey {
        kdf::derive::<32>(
            catalog_key,
            &[
                labels::CATALOG_SLOT_KEY,
                &self.epoch.to_be_bytes(),
                &self.index.to_be_bytes(),
            ],
        )
    }

    /// Every slot address a recovery scan must probe, given the current time.
    ///
    /// The scan covers the live epoch window: a Drop older than the maximum
    /// lifetime cannot still exist, so its epoch need not be probed.
    pub fn recovery_scan(now: Timestamp) -> impl Iterator<Item = Self> {
        let newest = Self::epoch_of(now);
        let oldest = newest.saturating_sub(catalog_epochs());
        (oldest..=newest)
            .flat_map(|epoch| (0..SLOTS_PER_EPOCH).map(move |index| Self { epoch, index }))
    }

    /// The number of lookups one full recovery scan performs.
    pub const fn scan_size() -> u64 {
        (catalog_epochs() + 1) * SLOTS_PER_EPOCH as u64
    }
}

/// What authority the Shelf holds over a Drop.
///
/// §6.2.30 records the failure this replaces: requiring a mutation capability to
/// save a Drop to the Shelf meant a recipient holding a valid read capability
/// could not record it at all. A descriptor stores whatever authority the user
/// actually has, and read-only entries are first-class.
#[derive(Clone, PartialEq, Eq)]
pub struct CatalogAuthority {
    /// The rights this Shelf holds.
    pub rights: Rights,
    /// The Grant those rights come from.
    pub grant_id: GrantId,
    /// The capability fragment, encrypted with everything else in the slot.
    pub capability: String,
}

impl core::fmt::Debug for CatalogAuthority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CatalogAuthority")
            .field("rights", &self.rights)
            .field("grant_id", &self.grant_id)
            .field("capability", &"<redacted>")
            .finish()
    }
}

impl Encode for CatalogAuthority {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        self.rights.encode(map.key(1));
        self.grant_id.encode(map.key(2));
        map.key(3).text(&self.capability);
        map.finish();
    }
}

impl Decode for CatalogAuthority {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let rights = Rights::decode(map.key(1)?)?;
        let grant_id = GrantId::decode(map.key(2)?)?;
        let capability = map.key(3)?.text_max(4096)?.to_owned();
        map.end()?;
        Ok(Self {
            rights,
            grant_id,
            capability,
        })
    }
}

/// One Drop's entry in the Shelf catalog (§11.2).
///
/// The descriptor deliberately contains **no Shelf identifier**. Nothing in a slot
/// says which Shelf wrote it, so two slots recovered by the same scan are related
/// only by the fact that one key opened both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogDescriptor {
    /// The Drop's scope nonce.
    pub scope: DropScope,
    /// The Drop's Head address.
    pub head_locator: Locator,
    /// Every validated, non-downgraded capability this Shelf holds.
    ///
    /// Different Grants can be incomparable.  Keeping a set avoids letting a
    /// later read link overwrite an already retained controller capability.
    pub authorities: Vec<CatalogAuthority>,
    /// A locally chosen title. Never leaves the client unencrypted.
    pub title: Option<String>,
    /// Locally chosen tags.
    pub tags: Vec<String>,
    /// When the Drop was created, coarsened.
    pub created_at: Timestamp,
    /// The Drop's expiry when it was last observed.
    ///
    /// Recorded alongside the boundary because they answer different questions:
    /// this is when the Drop is expected to disappear, the boundary is the
    /// latest it *could* be made to. Showing only the boundary would tell a user
    /// their seven-day Drop has 180 days left.
    pub expiry: Timestamp,
    /// The Drop's immutable maximum expiry, so the Shelf can display a truthful
    /// availability horizon.
    ///
    /// §6.2.31 records the failure: the reviewed prototype fabricated
    /// `now + 180 days` on import, so the Shelf displayed an availability horizon
    /// that had no relationship to the Drop's actual lifetime.
    pub absolute_max_expiry: Timestamp,
    /// The last Head generation and hash this Shelf saw.
    ///
    /// This is the local checkpoint that makes server rollback detectable (§5.2.3):
    /// a server that later serves an older generation contradicts a value the
    /// client already recorded.
    pub checkpoint: Option<Checkpoint>,
    /// Checkpoints recovered from mutable catalog records but not yet promoted
    /// to trusted local observations.
    pub recovery_checkpoints: Vec<Checkpoint>,
    /// What independently supports the trusted checkpoint's freshness.
    pub freshness: CheckpointFreshness,
}

/// Source of confidence in a Shelf checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointFreshness {
    /// Observed and retained by this device before the current recovery.
    RollbackAnchored = 1,
    /// Corroborated by a separately configured quorum.
    QuorumAnchored = 2,
    /// Corroborated by an independently signed witness tree head.
    WitnessAnchored = 3,
    /// Recovered only from the same mutable service; freshness is unknown.
    Unanchored = 4,
}

impl CheckpointFreshness {
    /// Stable user-facing classification.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::RollbackAnchored => "rollback anchored by this device",
            Self::QuorumAnchored => "freshness anchored by an independent quorum",
            Self::WitnessAnchored => "freshness anchored by an independent witness",
            Self::Unanchored => "unanchored; freshness unknown",
        }
    }
}

impl Encode for CheckpointFreshness {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(*self as u64);
    }
}

impl Decode for CheckpointFreshness {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        match reader.uint()? {
            1 => Ok(Self::RollbackAnchored),
            2 => Ok(Self::QuorumAnchored),
            3 => Ok(Self::WitnessAnchored),
            4 => Ok(Self::Unanchored),
            _ => Err(codec::CodecError::Invalid("unknown checkpoint freshness")),
        }
    }
}

/// A locally recorded observation of a Drop's Head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The generation observed.
    pub generation: u64,
    /// Digest of the signed canonical Head manifest observed at this generation.
    pub manifest_digest: Digest,
    /// The canonical service-visible authority-policy hash at that generation.
    pub authority_commitment: Digest,
    /// The immutable lifetime boundary observed for the Drop.
    pub absolute_max_expiry: Timestamp,
    /// When the observation was made, by the client's own clock.
    pub observed_at: Timestamp,
    /// Last verified roots for every pinned witness, retained across recovery.
    pub witness_tree_heads: Vec<SignedTreeHead>,
}

impl Encode for Checkpoint {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        map.key(1).uint(self.generation);
        self.manifest_digest.encode(map.key(2));
        self.authority_commitment.encode(map.key(3));
        self.absolute_max_expiry.encode(map.key(4));
        self.observed_at.encode(map.key(5));
        let mut witnesses = map.key(6).array(self.witness_tree_heads.len());
        for tree_head in &self.witness_tree_heads {
            tree_head.encode(witnesses.item());
        }
        witnesses.finish();
        map.finish();
    }
}

impl Decode for Checkpoint {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let generation = map.key(1)?.uint()?;
        let manifest_digest = Digest::decode(map.key(2)?)?;
        let authority_commitment = Digest::decode(map.key(3)?)?;
        let absolute_max_expiry = Timestamp::decode(map.key(4)?)?;
        let observed_at = Timestamp::decode(map.key(5)?)?;
        let witness_tree_heads = map
            .key(6)?
            .array(super::head::MAX_WITNESSES)?
            .collect(SignedTreeHead::decode)?;
        map.end()?;
        Ok(Self {
            generation,
            manifest_digest,
            authority_commitment,
            absolute_max_expiry,
            observed_at,
            witness_tree_heads,
        })
    }
}

impl CatalogDescriptor {
    /// The strongest display authority, without discarding incomparable ones.
    pub fn best_authority(&self) -> Option<&CatalogAuthority> {
        self.authorities.iter().max_by_key(|authority| {
            (
                authority.rights.contains(Rights::CONTROLLER),
                authority.rights.bits().count_ones(),
                authority.grant_id,
            )
        })
    }

    /// Whether the Drop can still exist at `now`.
    pub fn is_live(&self, now: Timestamp) -> bool {
        !now.is_at_or_after(self.absolute_max_expiry)
    }

    /// Time until the Drop is expected to disappear.
    pub fn time_remaining(&self, now: Timestamp) -> Duration {
        self.expiry
            .min(self.absolute_max_expiry)
            .saturating_since(now)
    }

    /// Time until the latest instant this Drop could be made to survive to.
    pub fn maximum_remaining(&self, now: Timestamp) -> Duration {
        self.absolute_max_expiry.saturating_since(now)
    }
}

impl Encode for CatalogDescriptor {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(11);
        self.scope.encode(map.key(1));
        self.head_locator.encode(map.key(2));
        {
            let mut authorities = map.key(3).array(self.authorities.len());
            for authority in &self.authorities {
                authority.encode(authorities.item());
            }
            authorities.finish();
        }
        match &self.title {
            None => map.key(4).null(),
            Some(title) => map.key(4).text(title),
        }
        {
            let mut list = map.key(5).array(self.tags.len());
            for tag in &self.tags {
                list.item().text(tag);
            }
            list.finish();
        }
        self.created_at.encode(map.key(6));
        self.expiry.encode(map.key(7));
        self.absolute_max_expiry.encode(map.key(8));
        match &self.checkpoint {
            None => map.key(9).null(),
            Some(checkpoint) => checkpoint.encode(map.key(9)),
        }
        {
            let mut checkpoints = map.key(10).array(self.recovery_checkpoints.len());
            for checkpoint in &self.recovery_checkpoints {
                checkpoint.encode(checkpoints.item());
            }
            checkpoints.finish();
        }
        self.freshness.encode(map.key(11));
        map.finish();
    }
}

impl Decode for CatalogDescriptor {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let scope = DropScope::decode(map.key(1)?)?;
        let head_locator = Locator::decode(map.key(2)?)?;
        let authorities = map
            .key(3)?
            .array(super::grant::MAX_GRANTS)?
            .collect(CatalogAuthority::decode)?;
        let title = map
            .key(4)?
            .option(|reader| reader.text_max(MAX_TITLE_LEN).map(str::to_owned))?;
        let tags = map
            .key(5)?
            .array(MAX_TAGS)?
            .collect(|item| item.text_max(MAX_TAG_LEN).map(str::to_owned))?;
        let created_at = Timestamp::decode(map.key(6)?)?;
        let expiry = Timestamp::decode(map.key(7)?)?;
        let absolute_max_expiry = Timestamp::decode(map.key(8)?)?;
        let checkpoint = map.key(9)?.option(Checkpoint::decode)?;
        let recovery_checkpoints = map
            .key(10)?
            .array(super::transition::MAX_AUTHORIZATION_PROOFS as usize)?
            .collect(Checkpoint::decode)?;
        let freshness = CheckpointFreshness::decode(map.key(11)?)?;
        map.end()?;
        let authorities_canonical = !authorities.is_empty()
            && authorities.windows(2).all(|pair| {
                (
                    pair[0].grant_id,
                    pair[0].rights,
                    pair[0].capability.as_str(),
                ) < (
                    pair[1].grant_id,
                    pair[1].rights,
                    pair[1].capability.as_str(),
                )
            })
            && authorities.iter().all(|authority| {
                crate::capability::Capability::parse(&authority.capability)
                    .ok()
                    .is_some_and(|capability| {
                        let grant = capability
                            .authority
                            .as_ref()
                            .map_or(crate::ids::ROOT_GRANT_ID, |value| value.grant);
                        capability.scope == scope
                            && capability.head_locator().ok() == Some(head_locator)
                            && capability.rights == authority.rights
                            && grant == authority.grant_id
                    })
            });
        let checkpoints_consistent = recovery_checkpoints
            .windows(2)
            .all(|pair| pair[0].generation < pair[1].generation);
        if !authorities_canonical || !checkpoints_consistent || expiry > absolute_max_expiry {
            return Err(codec::CodecError::Invalid(
                "catalog descriptor is not canonical or self-consistent",
            ));
        }
        Ok(Self {
            scope,
            head_locator,
            authorities,
            title,
            tags,
            created_at,
            expiry,
            absolute_max_expiry,
            checkpoint,
            recovery_checkpoints,
            freshness,
        })
    }
}

/// The contents of one catalog slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSlot {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// Monotonic generation for compare-and-swap.
    pub generation: u64,
    /// The descriptors held in this slot, in canonical order by scope.
    pub descriptors: Vec<CatalogDescriptor>,
}

impl CatalogSlot {
    /// An empty slot at generation one.
    pub fn empty(version: Version) -> Self {
        Self {
            version,
            generation: 1,
            descriptors: Vec::new(),
        }
    }

    /// Inserts or replaces a descriptor, advancing the generation.
    pub fn upsert(&self, descriptor: CatalogDescriptor) -> Result<Self, CatalogError> {
        let mut next = self.clone();
        next.generation = next.generation.saturating_add(1);
        if let Some(existing) = next
            .descriptors
            .iter_mut()
            .find(|existing| existing.scope == descriptor.scope)
        {
            *existing = descriptor;
        } else {
            if next.descriptors.len() >= MAX_DESCRIPTORS_PER_SLOT {
                return Err(CatalogError::SlotFull);
            }
            next.descriptors.push(descriptor);
        }
        next.descriptors.sort_unstable_by_key(|entry| entry.scope);
        Ok(next)
    }

    /// Removes a descriptor, advancing the generation.
    #[must_use]
    pub fn remove(&self, scope: DropScope) -> Self {
        let mut next = self.clone();
        next.generation = next.generation.saturating_add(1);
        next.descriptors.retain(|entry| entry.scope != scope);
        next
    }

    /// Drops entries whose Drops can no longer exist.
    #[must_use]
    pub fn prune(&self, now: Timestamp) -> Self {
        let mut next = self.clone();
        next.generation = next.generation.saturating_add(1);
        next.descriptors.retain(|entry| entry.is_live(now));
        next
    }

    /// Looks up a descriptor by scope.
    pub fn find(&self, scope: DropScope) -> Option<&CatalogDescriptor> {
        self.descriptors.iter().find(|entry| entry.scope == scope)
    }

    /// Checks the slot's invariants.
    pub fn validate(&self) -> Result<(), CatalogError> {
        if self.generation == 0 {
            return Err(CatalogError::ZeroGeneration);
        }
        if self.descriptors.len() > MAX_DESCRIPTORS_PER_SLOT {
            return Err(CatalogError::SlotFull);
        }
        if self
            .descriptors
            .windows(2)
            .any(|pair| pair[0].scope >= pair[1].scope)
        {
            return Err(CatalogError::UnorderedDescriptors);
        }
        Ok(())
    }
}

/// A catalog slot is invalid or cannot accept another entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    /// Generation zero is reserved for "no object".
    #[error("catalog slot generation must be at least one")]
    ZeroGeneration,
    /// The slot holds the maximum number of descriptors.
    #[error("catalog slot holds the maximum of {MAX_DESCRIPTORS_PER_SLOT} descriptors")]
    SlotFull,
    /// Descriptors are not a canonically ordered set.
    #[error("catalog descriptors must be a strictly ascending set")]
    UnorderedDescriptors,
}

impl Encode for CatalogSlot {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        self.version.encode(map.key(1));
        map.key(2).uint(self.generation);
        let mut list = map.key(3).array(self.descriptors.len());
        for descriptor in &self.descriptors {
            descriptor.encode(list.item());
        }
        list.finish();
        map.finish();
    }
}

impl Decode for CatalogSlot {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let generation = map.key(2)?.uint()?;
        let descriptors = map
            .key(3)?
            .array(MAX_DESCRIPTORS_PER_SLOT)?
            .collect(CatalogDescriptor::decode)?;
        map.end()?;
        let slot = Self {
            version,
            generation,
            descriptors,
        };
        slot.validate()
            .map_err(|_| codec::CodecError::Invalid("catalog slot violates an invariant"))?;
        Ok(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::RecoveryKey;
    use crate::time::MAX_LIFETIME;

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

    fn descriptor(scope: u8) -> CatalogDescriptor {
        let scope = DropScope::from_bytes([scope; 16]);
        let owner = crate::capability::Capability::owner(
            Version::CURRENT,
            scope,
            crate::keys::DropRoot::from_secret(SymmetricKey::new([scope.as_bytes()[0]; 32])),
            crate::keys::AuthoritySeed::from_secret(SymmetricKey::new(
                [scope.as_bytes()[0].wrapping_add(1); 32],
            )),
        );
        let reader = owner.to_read_only(0).unwrap();
        CatalogDescriptor {
            scope,
            head_locator: reader.head_locator().unwrap(),
            authorities: vec![CatalogAuthority {
                rights: Rights::READER,
                grant_id: crate::ids::ROOT_GRANT_ID,
                capability: reader.to_fragment(),
            }],
            title: Some("notes".into()),
            tags: vec!["work".into()],
            created_at: NOW,
            expiry: NOW.saturating_add(Duration::from_days(7)),
            absolute_max_expiry: NOW.saturating_add(MAX_LIFETIME),
            checkpoint: None,
            recovery_checkpoints: Vec::new(),
            freshness: CheckpointFreshness::RollbackAnchored,
        }
    }

    #[test]
    fn the_epoch_grid_matches_the_specified_arithmetic() {
        // ceil(180 / 7) = 26 epochs, 256 slots each.
        assert_eq!(catalog_epochs(), 26);
        assert_eq!(SLOTS_PER_EPOCH, 256);
        assert_eq!(SlotAddress::scan_size(), 27 * 256);
    }

    #[test]
    fn slot_derivation_matches_the_specification_text() {
        let roots = RecoveryKey::from_secret(SymmetricKey::new([3; 32])).roots();
        let address = SlotAddress {
            epoch: 2_800,
            index: 42,
        };

        let expected_locator = Locator::from_bytes(kdf::hmac_sha256(
            roots.locator.expose_slice(),
            &[
                b"catalog-slot-v10",
                &2_800u64.to_be_bytes(),
                &42u16.to_be_bytes(),
            ],
        ));
        assert_eq!(address.locator(&roots.locator), expected_locator);

        let expected_key = kdf::derive::<32>(
            &roots.catalog,
            &[
                b"catalog-slot-key-v10",
                &2_800u64.to_be_bytes(),
                &42u16.to_be_bytes(),
            ],
        );
        assert_eq!(address.key(&roots.catalog), expected_key);
    }

    #[test]
    fn slot_placement_is_deterministic_and_key_dependent() {
        let first = RecoveryKey::from_secret(SymmetricKey::new([1; 32])).roots();
        let second = RecoveryKey::from_secret(SymmetricKey::new([2; 32])).roots();
        let scope = DropScope::from_bytes([9; 16]);

        let a = SlotAddress::for_drop(&first.locator, scope, NOW);
        assert_eq!(a, SlotAddress::for_drop(&first.locator, scope, NOW));
        // A different Shelf places the same scope elsewhere, and derives a
        // different address for it in any case.
        let b = SlotAddress::for_drop(&second.locator, scope, NOW);
        assert_ne!(a.locator(&first.locator), b.locator(&second.locator));
    }

    /// `A-04`: no server-visible value is shared between two Shelves or two Drops.
    #[test]
    fn slot_locators_are_unique_across_the_grid() {
        let roots = RecoveryKey::from_secret(SymmetricKey::new([5; 32])).roots();
        let mut seen = std::collections::BTreeSet::new();
        for epoch in 2_800..2_804u64 {
            for index in 0..64u16 {
                let address = SlotAddress { epoch, index };
                assert!(
                    seen.insert(address.locator(&roots.locator)),
                    "slot locator collided"
                );
            }
        }
    }

    /// `A-12`: a full scan covers the live window and nothing outside it.
    #[test]
    fn the_recovery_scan_covers_the_live_window() {
        let addresses: Vec<_> = SlotAddress::recovery_scan(NOW).collect();
        assert_eq!(addresses.len() as u64, SlotAddress::scan_size());

        let newest = SlotAddress::epoch_of(NOW);
        let oldest = newest - catalog_epochs();
        assert!(
            addresses
                .iter()
                .all(|a| (oldest..=newest).contains(&a.epoch))
        );

        // A Drop created at the very edge of the window is still reachable.
        let oldest_live = Timestamp::from_secs(NOW.as_secs() - MAX_LIFETIME_SECS);
        assert!(
            addresses
                .iter()
                .any(|a| a.epoch == SlotAddress::epoch_of(oldest_live))
        );
    }

    #[test]
    fn one_extra_epoch_covers_every_drop_creation_offset() {
        let epoch_start = Timestamp::from_secs(1_700_000_000 / EPOCH_SECS * EPOCH_SECS);
        let slot_maximum = epoch_start.saturating_add(
            crate::time::MAX_LIFETIME.saturating_add(Duration::from_secs(EPOCH_SECS)),
        );
        for offset in 0..EPOCH_SECS {
            let drop_maximum = epoch_start
                .saturating_add(Duration::from_secs(offset))
                .saturating_add(crate::time::MAX_LIFETIME);
            assert!(slot_maximum >= drop_maximum);
        }
    }

    /// `A-12`: slot overflow must be an error, never a silently dropped Drop.
    #[test]
    fn a_full_slot_refuses_rather_than_losing_an_entry() {
        let mut slot = CatalogSlot::empty(Version::CURRENT);
        for index in 0..MAX_DESCRIPTORS_PER_SLOT {
            slot = slot
                .upsert(descriptor(u8::try_from(index).unwrap()))
                .unwrap();
        }
        assert_eq!(slot.descriptors.len(), MAX_DESCRIPTORS_PER_SLOT);
        assert_eq!(
            slot.upsert(descriptor(200)).unwrap_err(),
            CatalogError::SlotFull
        );
        // Replacing an existing entry still works when full.
        let replaced = slot.upsert(descriptor(0)).unwrap();
        assert_eq!(replaced.descriptors.len(), MAX_DESCRIPTORS_PER_SLOT);
    }

    #[test]
    fn slot_mutations_advance_the_generation_and_stay_canonical() {
        let slot = CatalogSlot::empty(Version::CURRENT);
        let one = slot.upsert(descriptor(5)).unwrap();
        let two = one.upsert(descriptor(1)).unwrap();
        assert_eq!(two.generation, 3);
        assert!(two.descriptors[0].scope < two.descriptors[1].scope);
        two.validate().unwrap();

        let removed = two.remove(DropScope::from_bytes([5; 16]));
        assert_eq!(removed.generation, 4);
        assert_eq!(removed.descriptors.len(), 1);
        assert!(removed.find(DropScope::from_bytes([5; 16])).is_none());
    }

    /// §6.2.30: a read-only capability must be storable in the Shelf.
    #[test]
    fn read_only_entries_are_first_class() {
        let slot = CatalogSlot::empty(Version::CURRENT)
            .upsert(descriptor(1))
            .unwrap();
        let entry = slot.find(DropScope::from_bytes([1; 16])).unwrap();
        assert_eq!(entry.best_authority().unwrap().rights, Rights::READER);
        assert!(!entry.best_authority().unwrap().capability.is_empty());
    }

    /// §6.2.31: the displayed horizon must be the Drop's real one.
    #[test]
    fn descriptors_carry_the_real_lifetime_not_a_fabricated_one() {
        let entry = descriptor(1);
        assert_eq!(entry.absolute_max_expiry, NOW.saturating_add(MAX_LIFETIME));
        assert!(entry.is_live(NOW));
        // The two horizons are different questions and are reported separately.
        assert_eq!(entry.time_remaining(NOW), Duration::from_days(7));
        assert_eq!(entry.maximum_remaining(NOW), MAX_LIFETIME);
        assert!(!entry.is_live(NOW.saturating_add(MAX_LIFETIME)));
        assert_eq!(
            entry.time_remaining(NOW.saturating_add(MAX_LIFETIME)),
            Duration::ZERO
        );
    }

    #[test]
    fn pruning_removes_only_expired_entries() {
        let mut slot = CatalogSlot::empty(Version::CURRENT);
        slot = slot.upsert(descriptor(1)).unwrap();
        let mut stale = descriptor(2);
        stale.absolute_max_expiry = NOW;
        slot = slot.upsert(stale).unwrap();

        let pruned = slot.prune(NOW);
        assert_eq!(pruned.descriptors.len(), 1);
        assert_eq!(pruned.descriptors[0].scope, DropScope::from_bytes([1; 16]));
    }

    #[test]
    fn slots_and_descriptors_round_trip() {
        let mut slot = CatalogSlot::empty(Version::CURRENT);
        let mut entry = descriptor(3);
        entry.checkpoint = Some(Checkpoint {
            generation: 12,
            manifest_digest: Digest::from_bytes([3; 32]),
            authority_commitment: Digest::from_bytes([4; 32]),
            absolute_max_expiry: entry.absolute_max_expiry,
            observed_at: NOW,
            witness_tree_heads: Vec::new(),
        });
        slot = slot.upsert(entry).unwrap();
        assert_eq!(
            CatalogSlot::from_canonical(&slot.to_canonical()).unwrap(),
            slot
        );
    }

    #[test]
    fn an_unordered_slot_is_rejected_on_decode() {
        let slot = CatalogSlot {
            version: Version::CURRENT,
            generation: 1,
            descriptors: vec![descriptor(5), descriptor(1)],
        };
        assert_eq!(slot.validate(), Err(CatalogError::UnorderedDescriptors));
        assert!(CatalogSlot::from_canonical(&slot.to_canonical()).is_err());
    }

    #[test]
    fn a_descriptor_names_no_shelf() {
        // The absence is the property: encoding a descriptor must not produce any
        // value derived from the root beyond the per-Drop material it carries.
        let roots = RecoveryKey::from_secret(SymmetricKey::new([7; 32])).roots();
        let encoded = descriptor(1).to_canonical();
        for root in [
            &roots.catalog,
            &roots.locator,
            &roots.persona_root,
            &roots.check,
        ] {
            assert!(
                !encoded
                    .windows(32)
                    .any(|window| window == root.expose_slice()),
                "a root key leaked into a catalog descriptor"
            );
        }
    }
}
