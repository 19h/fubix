//! The Shelf: the client-side collection of Drop descriptors (§11, §7).
//!
//! # Three profiles, stated rather than implied
//!
//! §5.2.9 rejects a single default. A client-only Shelf is the strongest at-rest
//! unlinkability profile and does not satisfy the stated requirement that a
//! Recovery Key rebuild the collection on a clean device; a server catalog
//! satisfies recovery and creates an access pattern. Both are true, so both exist
//! and the interface names which is in force:
//!
//! | Profile | Recovery on a clean device | What the service learns |
//! |---|---|---|
//! | [`ShelfProfile::Ephemeral`] | none — the link is the only way back | nothing |
//! | [`ShelfProfile::LocalOnly`] | from an encrypted export you made | nothing |
//! | [`ShelfProfile::Recoverable`] | from the Recovery Key alone | the shape of a recovery scan |
//!
//! # What sharding does and does not buy
//!
//! There is no manifest. A descriptor lives in one of `26 × 256` candidate slots,
//! chosen by an HMAC of the Drop's scope nonce under a key the service does not
//! have, in the epoch of the Drop's creation week. Two Drops created in different
//! weeks occupy unrelated address regions, and no stable object identifies the
//! Shelf.
//!
//! §11.3 states the limit and this module repeats it: a service that observes one
//! recovery scan can group the lookups made during that scan. Sharding removes
//! the stable rendezvous object; it provides no query privacy. Stronger options —
//! downloading a whole shard, PIR, ORAM, separated operators behind Tor or OHTTP,
//! cover schedules — are deployment choices, and `A-17` requires that whichever
//! is active be stated rather than assumed.

use std::collections::{BTreeMap, BTreeSet};

use fubix_proto::capability::Capability;
use fubix_proto::crypto::{Digest, SymmetricKey, kdf};
use fubix_proto::ids::DropScope;
use fubix_proto::keys::{AuthoritySeed, RecoveryKey, RootKeys};
use fubix_proto::objects::catalog::EPOCH_SECS;
use fubix_proto::objects::{
    CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness,
    Discriminator, HeadState, ObjectHeader, ObjectKind, SlotAddress,
};
use fubix_proto::padding::Profile;
use fubix_proto::rights::Rights;
use fubix_proto::suite::Version;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::ServerAuthority;
use fubix_proto::wire::{DestructiveReceipt, Operation};

use crate::error::{ClientError, Result};
use crate::mutation::PendingMutation;

/// How many slot probes a recovery scan keeps in flight.
pub const RECOVERY_CONCURRENCY: usize = 24;
use crate::session::Session;
pub use crate::status::ShelfProfile;

/// Why one recovery candidate could not be classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryFailureKind {
    /// The service request failed or returned an unusable protocol response.
    Transport,
    /// A record occupied the derived locator but failed authenticated decoding.
    MalformedOccupiedRecord,
    /// The native task running the probe failed.
    Task,
}

/// One indeterminate recovery candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryFailure {
    /// Candidate address, absent only if a task failed before returning it.
    pub address: Option<SlotAddress>,
    /// Failure classification.
    pub kind: RecoveryFailureKind,
}

/// Complete evidence from one recovery scan.
#[derive(Debug)]
pub struct RecoveryReport {
    /// Descriptors recovered from authenticated occupied slots.
    pub shelf: Shelf,
    /// Number of authenticated occupied slots read successfully.
    pub successful_slots: usize,
    /// Number of candidate locators the service conclusively reported absent.
    pub confirmed_absences: usize,
    /// Number of catalog entries whose Drop is no longer available (expired,
    /// deleted, or revoked) and was skipped rather than aborting recovery.
    pub skipped_unavailable: usize,
    /// Candidates that remain indeterminate and must be retried.
    pub failed_probes: Vec<RecoveryFailure>,
}

impl RecoveryReport {
    /// Whether every candidate was classified as absent or authenticated.
    pub fn is_complete(&self) -> bool {
        self.failed_probes.is_empty()
    }

    /// Returns the Shelf only after proving scan completeness.
    pub fn into_complete(self) -> Result<Shelf> {
        if self.failed_probes.is_empty() {
            Ok(self.shelf)
        } else {
            Err(ClientError::IncompleteRecovery {
                failed: self.failed_probes.len(),
            })
        }
    }
}

enum ProbeResult {
    Slot(CatalogSlot),
    Absent,
    Failed(RecoveryFailureKind),
}

/// The client-side collection of Drops.
#[derive(Debug, Clone)]
pub struct Shelf {
    profile: ShelfProfile,
    roots: Option<RootKeys>,
    version: Version,
    padding: Profile,
    entries: BTreeMap<DropScope, CatalogDescriptor>,
    destructive_receipts: BTreeMap<DropScope, DestructiveReceipt>,
    // Exact catalog locations that must be reconciled. Keeping the address,
    // rather than only the scope, is what lets deletion and epoch migration
    // remove a descriptor from its old slot after the local entry is gone.
    dirty: BTreeMap<SlotAddress, BTreeSet<DropScope>>,
}

impl Shelf {
    /// A Shelf that records nothing: Profile E.
    pub fn ephemeral() -> Self {
        Self::with(ShelfProfile::Ephemeral, None)
    }

    /// A Shelf held only on this device: Profile L.
    pub fn local_only(recovery: &RecoveryKey) -> Self {
        Self::with(ShelfProfile::LocalOnly, Some(recovery.roots()))
    }

    /// A Shelf recoverable from the Recovery Key: Profile R.
    pub fn recoverable(recovery: &RecoveryKey) -> Self {
        Self::with(ShelfProfile::Recoverable, Some(recovery.roots()))
    }

    fn with(profile: ShelfProfile, roots: Option<RootKeys>) -> Self {
        Self {
            profile,
            roots,
            version: Version::CURRENT,
            padding: Profile::PowerOfTwo,
            entries: BTreeMap::new(),
            destructive_receipts: BTreeMap::new(),
            dirty: BTreeMap::new(),
        }
    }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn with_roots(profile: ShelfProfile, roots: Option<RootKeys>) -> Result<Self> {
        if profile != ShelfProfile::Ephemeral && roots.is_none() {
            return Err(ClientError::LocalState(
                "durable Shelf profile has no root keys".into(),
            ));
        }
        Ok(Self::with(profile, roots))
    }

    /// Which profile this Shelf is in.
    pub const fn profile(&self) -> ShelfProfile {
        self.profile
    }

    /// The root key set, when the Shelf has one.
    pub const fn roots(&self) -> Option<&RootKeys> {
        self.roots.as_ref()
    }

    /// Every recorded Drop, oldest first.
    pub fn entries(&self) -> impl Iterator<Item = &CatalogDescriptor> {
        self.entries.values()
    }

    /// How many Drops are recorded.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the Shelf records nothing.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a recorded Drop.
    pub fn get(&self, scope: DropScope) -> Option<&CatalogDescriptor> {
        self.entries.get(&scope)
    }

    /// Records a Drop, whatever authority the user actually holds over it.
    ///
    /// §6.2.30: a recipient holding only a read capability must be able to record
    /// the Drop. Requiring a mutation capability, as the reviewed prototype did,
    /// makes read-only entries impossible and contradicts ordinary Shelf
    /// semantics.
    pub fn record(
        &mut self,
        capability: &Capability,
        head: &HeadState,
        manifest: Digest,
        now: Timestamp,
    ) -> Result<()> {
        if self.profile == ShelfProfile::Ephemeral {
            return Ok(());
        }
        self.verify_observation(head, manifest, capability.scope)?;
        self.record_verified(capability, head, manifest, now)
    }

    fn record_verified(
        &mut self,
        capability: &Capability,
        head: &HeadState,
        manifest: Digest,
        now: Timestamp,
    ) -> Result<()> {
        if self
            .destructive_receipts
            .get(&capability.scope)
            .is_some_and(|receipt| {
                receipt.operation == Operation::Delete
                    && !now.is_at_or_after(receipt.absolute_max_expiry)
            })
        {
            return Err(ClientError::Verification(
                "Drop contradicts a locally anchored terminal Delete receipt".into(),
            ));
        }
        let head_locator = capability.head_locator()?;
        let checkpoint = Some(Self::checkpoint(head, manifest, now));
        let authority = catalog_authority(capability);
        let descriptor = if let Some(existing) = self.entries.get(&capability.scope) {
            if existing.head_locator != head_locator
                || existing.absolute_max_expiry != head.absolute_max_expiry
            {
                return Err(ClientError::Tampered);
            }
            CatalogDescriptor {
                scope: capability.scope,
                head_locator,
                authorities: merge_authorities(
                    existing.authorities.clone(),
                    core::iter::once(authority),
                    capability.scope,
                    head_locator,
                )?,
                title: existing.title.clone(),
                tags: existing.tags.clone(),
                created_at: existing.created_at,
                expiry: head.expiry,
                absolute_max_expiry: existing.absolute_max_expiry,
                checkpoint,
                recovery_checkpoints: existing.recovery_checkpoints.clone(),
                freshness: if head.witnesses.is_empty() {
                    existing.freshness
                } else {
                    CheckpointFreshness::WitnessAnchored
                },
            }
        } else {
            CatalogDescriptor {
                scope: capability.scope,
                head_locator,
                authorities: vec![authority],
                title: None,
                tags: Vec::new(),
                created_at: creation_time(head.absolute_max_expiry),
                // §6.2.31: both horizons are taken from the Head, never fabricated
                // as "now + 180 days" on import.
                expiry: head.expiry,
                absolute_max_expiry: head.absolute_max_expiry,
                checkpoint,
                recovery_checkpoints: Vec::new(),
                freshness: if head.witnesses.is_empty() {
                    CheckpointFreshness::RollbackAnchored
                } else {
                    CheckpointFreshness::WitnessAnchored
                },
            }
        };
        let created_at = descriptor.created_at;
        self.entries.insert(capability.scope, descriptor);
        self.mark_dirty(capability.scope, created_at);
        Ok(())
    }

    /// Records a Head whose exact authorization lineage was authenticated while
    /// it was opened. Unlike [`Self::record`], this path may advance to a higher
    /// generation, but only after proving the retained checkpoint is an exact
    /// ancestor.
    pub fn record_authenticated(
        &mut self,
        observation: &crate::drop::AuthenticatedObservation,
        now: Timestamp,
    ) -> Result<()> {
        if self.profile == ShelfProfile::Ephemeral {
            return Ok(());
        }
        let scope = observation.capability.scope;
        if let Some(previous) = self
            .entries
            .get(&scope)
            .and_then(|entry| entry.checkpoint.as_ref())
        {
            Self::verify_floor_with_ranges(
                &observation.head,
                observation.manifest,
                previous,
                &observation.verified_ranges,
            )?;
            observation.authenticates_checkpoint(previous)?;
        }
        self.record_verified(
            &observation.capability,
            &observation.head,
            observation.manifest,
            now,
        )
    }

    /// Updates the local checkpoint after observing a Head.
    ///
    /// This is the record that makes a rollback detectable (§5.2.3): a service
    /// that later serves an older generation contradicts a value this device has
    /// already written down.
    pub fn observe(
        &mut self,
        head: &HeadState,
        manifest: Digest,
        scope: DropScope,
        now: Timestamp,
    ) -> Result<()> {
        self.verify_observation(head, manifest, scope)?;
        let Some(entry) = self.entries.get_mut(&scope) else {
            return Ok(());
        };
        entry.expiry = head.expiry;
        entry.checkpoint = Some(Self::checkpoint(head, manifest, now));
        if !head.witnesses.is_empty() {
            entry.freshness = CheckpointFreshness::WitnessAnchored;
        }
        let created_at = entry.created_at;
        self.mark_dirty(scope, created_at);
        Ok(())
    }

    /// Checks a Head against the prior trusted observation without mutating it.
    pub fn verify_observation(
        &self,
        head: &HeadState,
        manifest: Digest,
        scope: DropScope,
    ) -> Result<()> {
        let Some(previous) = self
            .entries
            .get(&scope)
            .and_then(|entry| entry.checkpoint.clone())
        else {
            return Ok(());
        };
        Self::verify_checkpoint(head, manifest, &previous)
    }

    /// Checks a freshly authenticated Head against a checkpoint before any
    /// history reachable from that Head is accepted or rendered.
    pub fn verify_checkpoint(
        head: &HeadState,
        manifest: Digest,
        previous: &Checkpoint,
    ) -> Result<()> {
        Self::verify_checkpoint_floor(head, manifest, previous)?;
        if head.generation != previous.generation {
            return Err(ClientError::Verification(
                "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
            ));
        }
        Ok(())
    }

    /// Checks rollback/witness metadata before the caller authenticates exact
    /// ancestry through the authorization chain.
    pub(crate) fn verify_checkpoint_floor(
        head: &HeadState,
        manifest: Digest,
        previous: &Checkpoint,
    ) -> Result<()> {
        Self::verify_floor_with_ranges(head, manifest, previous, &[])
    }

    pub(crate) fn verify_floor_with_ranges(
        head: &HeadState,
        manifest: Digest,
        previous: &Checkpoint,
        verified: &[(
            fubix_proto::witness::SignedTreeHead,
            fubix_proto::witness::SignedTreeHead,
        )],
    ) -> Result<()> {
        if head.absolute_max_expiry != previous.absolute_max_expiry {
            return Err(ClientError::Tampered);
        }
        if head.generation < previous.generation {
            return Err(ClientError::Verification(format!(
                "the service returned generation {} for a Drop this device last saw at {}",
                head.generation, previous.generation
            )));
        }
        if head.generation == previous.generation
            && (manifest != previous.manifest_digest
                || head.authority_commitment() != previous.authority_commitment)
        {
            return Err(ClientError::Verification(
                "the service returned a different Head at an already observed generation".into(),
            ));
        }
        for prior_tree_head in &previous.witness_tree_heads {
            let Some(anchor) = head.witness_anchor else {
                return Err(ClientError::Verification(
                    "the service removed a previously pinned witness receipt".into(),
                ));
            };
            let Some(receipt) = head
                .witnesses
                .iter()
                .find(|receipt| receipt.tree_head.witness == prior_tree_head.witness)
            else {
                return Err(ClientError::Verification(
                    "the service removed a previously pinned witness operator".into(),
                ));
            };
            if (receipt.tree_head == *prior_tree_head
                || verified.contains(&(*prior_tree_head, receipt.tree_head)))
                && receipt.verifies_target(
                    receipt.manifest_generation,
                    anchor,
                    prior_tree_head.witness,
                )
            {
                continue;
            }
            if !receipt.verify_for(
                receipt.manifest_generation,
                anchor,
                prior_tree_head.witness,
                Some(prior_tree_head),
            ) {
                return Err(ClientError::Verification(
                    "the witness receipt is not consistent with the previously pinned tree head"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Advances a Shelf checkpoint from a fully authenticated open Drop.
    pub fn observe_authenticated(
        &mut self,
        drop: &crate::drop::Drop<'_>,
        now: Timestamp,
    ) -> Result<()> {
        self.record_authenticated(&drop.authenticated_observation()?, now)
    }

    fn checkpoint(head: &HeadState, manifest: Digest, now: Timestamp) -> Checkpoint {
        Checkpoint {
            generation: head.generation,
            manifest_digest: manifest,
            authority_commitment: head.authority_commitment(),
            absolute_max_expiry: head.absolute_max_expiry,
            observed_at: now,
            witness_tree_heads: head
                .witnesses
                .iter()
                .map(|receipt| receipt.tree_head)
                .collect(),
        }
    }

    /// Gives a Drop a local title and tags. Never seen by the service.
    ///
    /// Values are bounded to the catalog descriptor codec limits so an
    /// annotation can never render the encrypted Shelf unreadable on reload.
    pub fn annotate(&mut self, scope: DropScope, title: Option<String>, tags: Vec<String>) {
        if let Some(entry) = self.entries.get_mut(&scope) {
            entry.title = title.map(|raw| {
                truncate_utf8(&raw, fubix_proto::objects::catalog::MAX_TITLE_LEN).to_owned()
            });
            entry.tags = tags
                .into_iter()
                .take(fubix_proto::objects::catalog::MAX_TAGS)
                .map(|tag| {
                    truncate_utf8(&tag, fubix_proto::objects::catalog::MAX_TAG_LEN).to_owned()
                })
                .collect();
            let created_at = entry.created_at;
            self.mark_dirty(scope, created_at);
        }
    }

    /// Folds a descriptor in without overwriting a newer local checkpoint.
    ///
    /// Used when merging a recovered Shelf into a live one: the recovered copy
    /// may be older than what this device has already seen, and a checkpoint that
    /// moved backwards would disarm the rollback check that depends on it.
    pub fn merge_entry(&mut self, mut incoming: CatalogDescriptor) -> Result<()> {
        validate_descriptor_authorities(&incoming)?;
        incoming
            .recovery_checkpoints
            .extend(incoming.checkpoint.take());
        incoming.freshness = CheckpointFreshness::Unanchored;
        canonicalize_checkpoints(&mut incoming.recovery_checkpoints)?;
        incoming.created_at = creation_time(incoming.absolute_max_expiry);

        let Some(existing) = self.entries.get(&incoming.scope).cloned() else {
            self.mark_dirty(incoming.scope, incoming.created_at);
            self.entries.insert(incoming.scope, incoming);
            return Ok(());
        };
        if existing.head_locator != incoming.head_locator
            || existing.absolute_max_expiry != incoming.absolute_max_expiry
        {
            return Err(ClientError::Verification(
                "recovered catalog descriptors disagree on immutable Drop identity".into(),
            ));
        }
        if let Some(trusted) = &existing.checkpoint {
            for candidate in &incoming.recovery_checkpoints {
                reject_equal_generation_fork(trusted, candidate)?;
            }
        }
        let mut recovered = existing.recovery_checkpoints.clone();
        recovered.extend(incoming.recovery_checkpoints);
        canonicalize_checkpoints(&mut recovered)?;
        let authorities = merge_authorities(
            existing.authorities.clone(),
            incoming.authorities,
            existing.scope,
            existing.head_locator,
        )?;
        self.mark_dirty(existing.scope, existing.created_at);
        self.mark_dirty(incoming.scope, incoming.created_at);
        self.entries.insert(
            existing.scope,
            CatalogDescriptor {
                scope: existing.scope,
                head_locator: existing.head_locator,
                authorities,
                recovery_checkpoints: recovered,
                // Title and tags are local policy. Recovery never overwrites a
                // value already chosen by this device.
                title: existing.title,
                tags: existing.tags,
                created_at: creation_time(existing.absolute_max_expiry),
                checkpoint: existing.checkpoint,
                freshness: existing.freshness,
                expiry: existing.expiry.max(incoming.expiry),
                absolute_max_expiry: existing.absolute_max_expiry,
            },
        );
        Ok(())
    }

    /// Merges a recovered catalog only after one current Drop open proves exact
    /// ancestry for every retained local and recovered checkpoint.
    pub async fn merge_recovered(
        &mut self,
        session: &Session,
        recovered: &Shelf,
        recovery: &RecoveryKey,
        now: Timestamp,
    ) -> Result<()> {
        for incoming in recovered.entries.values() {
            validate_descriptor_authorities(incoming)?;
            let existing = self.entries.get(&incoming.scope).cloned();
            if let Some(existing) = &existing
                && (existing.head_locator != incoming.head_locator
                    || existing.absolute_max_expiry != incoming.absolute_max_expiry)
            {
                return Err(ClientError::Verification(
                    "recovery conflicts with the retained Drop identity".into(),
                ));
            }

            let mut checkpoints = Vec::new();
            if let Some(existing) = &existing {
                checkpoints.extend(existing.checkpoint.clone());
                checkpoints.extend(existing.recovery_checkpoints.clone());
            }
            checkpoints.extend(incoming.checkpoint.clone());
            checkpoints.extend(incoming.recovery_checkpoints.clone());
            canonicalize_checkpoints(&mut checkpoints)?;

            let authorities = merge_authorities(
                existing
                    .as_ref()
                    .map_or_else(Vec::new, |entry| entry.authorities.clone()),
                incoming.authorities.clone(),
                incoming.scope,
                incoming.head_locator,
            )?;
            let mut sorted = authorities.clone();
            sorted.sort_unstable_by_key(|authority| {
                core::cmp::Reverse((
                    authority.rights.contains(Rights::CONTROLLER),
                    authority.rights.bits().count_ones(),
                ))
            });
            let mut opened = None;
            for authority in sorted {
                let capability = Capability::parse(&authority.capability)?;
                match crate::drop::Drop::open_checked_many(
                    session,
                    capability,
                    recovery.roots().persona(incoming.scope),
                    checkpoints.clone(),
                )
                .await
                {
                    Ok(drop) => {
                        opened = Some(drop);
                        break;
                    }
                    Err(ClientError::Unauthorized | ClientError::Unavailable) => {}
                    Err(error) => return Err(error),
                }
            }
            let Some(drop) = opened else {
                // An individual expired, deleted, or revoked Drop must not
                // block merging all other healthy recovered entries. Tampered
                // or forked Drops still fail closed above.
                continue;
            };

            let freshness = existing.as_ref().map_or(incoming.freshness, |entry| {
                if entry.freshness == CheckpointFreshness::Unanchored {
                    incoming.freshness
                } else {
                    entry.freshness
                }
            });
            let created_at = creation_time(incoming.absolute_max_expiry);
            self.entries.insert(
                incoming.scope,
                CatalogDescriptor {
                    scope: incoming.scope,
                    head_locator: incoming.head_locator,
                    authorities,
                    title: existing
                        .as_ref()
                        .and_then(|entry| entry.title.clone())
                        .or_else(|| incoming.title.clone()),
                    tags: existing
                        .as_ref()
                        .map_or_else(|| incoming.tags.clone(), |entry| entry.tags.clone()),
                    created_at,
                    expiry: drop.head().expiry,
                    absolute_max_expiry: incoming.absolute_max_expiry,
                    checkpoint: existing.as_ref().and_then(|entry| entry.checkpoint.clone()),
                    recovery_checkpoints: checkpoints,
                    freshness,
                },
            );
            self.record_authenticated(&drop.authenticated_observation()?, now)?;
            let entry = self
                .entries
                .get_mut(&incoming.scope)
                .ok_or(ClientError::Tampered)?;
            entry.freshness = if drop.head().witnesses.is_empty() {
                freshness
            } else {
                CheckpointFreshness::WitnessAnchored
            };
            self.mark_dirty(incoming.scope, created_at);
        }
        Ok(())
    }

    /// Anchors an accepted mutation using only the exact locally constructed
    /// successor recorded before CAS.
    pub fn anchor_mutation(&mut self, mutation: &PendingMutation) -> Result<()> {
        let capability = Capability::parse(&mutation.capability)?;
        if capability.scope != mutation.scope {
            return Err(ClientError::Tampered);
        }
        let authority = catalog_authority(&capability);
        let existing = self.entries.get(&mutation.scope).cloned();
        let head_locator = capability.head_locator()?;
        if let Some(existing) = &existing {
            if existing.head_locator != head_locator
                || existing.absolute_max_expiry != mutation.successor.absolute_max_expiry
            {
                return Err(ClientError::Tampered);
            }
            if let Some(current) = &existing.checkpoint {
                if current.absolute_max_expiry != mutation.successor.absolute_max_expiry {
                    return Err(ClientError::Tampered);
                }
                if let Some(predecessor) = &mutation.predecessor {
                    reject_equal_generation_fork(current, predecessor)?;
                }
                reject_equal_generation_fork(current, &mutation.successor)?;
            }
        }
        let preserve_current = existing
            .as_ref()
            .and_then(|entry| entry.checkpoint.as_ref())
            .is_some_and(|current| current.generation >= mutation.successor.generation);
        let created_at = existing.as_ref().map_or_else(
            || creation_time(mutation.successor.absolute_max_expiry),
            |entry| entry.created_at,
        );
        let authorities = merge_authorities(
            existing
                .as_ref()
                .map_or_else(Vec::new, |entry| entry.authorities.clone()),
            core::iter::once(authority),
            mutation.scope,
            head_locator,
        )?;
        self.entries.insert(
            mutation.scope,
            CatalogDescriptor {
                scope: mutation.scope,
                head_locator,
                authorities,
                title: existing.as_ref().and_then(|entry| entry.title.clone()),
                tags: existing
                    .as_ref()
                    .map_or_else(Vec::new, |entry| entry.tags.clone()),
                created_at,
                expiry: if preserve_current {
                    existing
                        .as_ref()
                        .map_or(mutation.expiry, |entry| entry.expiry)
                } else {
                    mutation.expiry
                },
                absolute_max_expiry: mutation.successor.absolute_max_expiry,
                checkpoint: if preserve_current {
                    existing.as_ref().and_then(|entry| entry.checkpoint.clone())
                } else {
                    Some(mutation.successor.clone())
                },
                recovery_checkpoints: existing
                    .as_ref()
                    .map_or_else(Vec::new, |entry| entry.recovery_checkpoints.clone()),
                freshness: if preserve_current {
                    existing
                        .as_ref()
                        .map_or(CheckpointFreshness::RollbackAnchored, |entry| {
                            entry.freshness
                        })
                } else if mutation.successor.witness_tree_heads.is_empty() {
                    CheckpointFreshness::RollbackAnchored
                } else {
                    CheckpointFreshness::WitnessAnchored
                },
            },
        );
        self.mark_dirty(mutation.scope, created_at);
        Ok(())
    }

    /// Anchors the exact authenticated state used to reconcile a pending
    /// mutation. The journal capability is merged only as authority; it cannot
    /// replace a newer authenticated descendant with the expected successor.
    pub fn anchor_reconciled_mutation(
        &mut self,
        mutation: &PendingMutation,
        observation: &crate::drop::AuthenticatedObservation,
    ) -> Result<()> {
        let capability = Capability::parse(&mutation.capability)?;
        if capability.scope != mutation.scope
            || observation.capability.scope != mutation.scope
            || capability.head_locator()? != observation.capability.head_locator()?
        {
            return Err(ClientError::Tampered);
        }
        observation.authenticates_checkpoint(&mutation.successor)?;
        self.record_authenticated(observation, observation.observed_at)?;
        self.anchor_mutation(mutation)
    }

    /// Durably records an exact destructive terminal receipt. A Delete receipt
    /// is a rollback anchor: live state for the same locator is rejected through
    /// the immutable lifetime boundary. Purge receipts coexist with the Head.
    pub fn anchor_destructive_receipt(
        &mut self,
        scope: DropScope,
        capability: &Capability,
        receipt: DestructiveReceipt,
    ) -> Result<()> {
        if capability.scope != scope
            || capability.head_locator()? != receipt.locator
            || !matches!(
                receipt.operation,
                Operation::Purge | Operation::Delete | Operation::CompactHistory
            )
            || !receipt.accounting_valid()
        {
            return Err(ClientError::Tampered);
        }
        if let Some(existing) = self.entries.get(&scope)
            && (existing.head_locator != receipt.locator
                || existing.absolute_max_expiry != receipt.absolute_max_expiry)
        {
            return Err(ClientError::Tampered);
        }
        if let Some(previous) = self.destructive_receipts.get(&scope)
            && previous != &receipt
            && previous.operation == Operation::Delete
        {
            return Err(ClientError::Verification(
                "terminal Delete receipt conflicts with retained local state".into(),
            ));
        }
        self.destructive_receipts.insert(scope, receipt);
        if receipt.operation == Operation::Delete {
            self.forget(scope);
        }
        Ok(())
    }

    /// Records an authenticated compaction successor together with its matching
    /// terminal receipt. Persist the Shelf only after this method succeeds.
    pub fn anchor_compaction(
        &mut self,
        operation: &crate::PendingDestructiveOperation,
        receipt: DestructiveReceipt,
        observation: &crate::AuthenticatedObservation,
    ) -> Result<()> {
        operation.verify_terminal(&receipt, Some(observation))?;
        self.record_authenticated(observation, observation.observed_at)?;
        let capability = Capability::parse(&operation.capability)?;
        self.anchor_destructive_receipt(operation.scope, &capability, receipt)
    }

    /// Exact retained destructive receipt for a Drop, if any.
    pub fn destructive_receipt(&self, scope: DropScope) -> Option<&DestructiveReceipt> {
        self.destructive_receipts.get(&scope)
    }

    /// Forgets a Drop locally. Does not touch the service.
    pub fn forget(&mut self, scope: DropScope) {
        if let Some(removed) = self.entries.remove(&scope) {
            self.mark_dirty(scope, removed.created_at);
        }
    }

    /// Drops entries whose Drops can no longer exist.
    pub fn prune(&mut self, now: Timestamp) -> usize {
        let expired: Vec<DropScope> = self
            .entries
            .iter()
            .filter(|(_, entry)| !entry.is_live(now))
            .map(|(scope, _)| *scope)
            .collect();
        for scope in &expired {
            if let Some(removed) = self.entries.remove(scope) {
                self.mark_dirty(*scope, removed.created_at);
            }
        }
        self.destructive_receipts
            .retain(|_, receipt| !now.is_at_or_after(receipt.absolute_max_expiry));
        expired.len()
    }

    /// Publishes changed slots to the catalog service.
    ///
    /// A no-op outside [`ShelfProfile::Recoverable`]: the other two profiles keep
    /// no server-side catalog at all, which is the whole of what they buy.
    pub async fn publish(&mut self, session: &Session) -> Result<usize> {
        if self.profile != ShelfProfile::Recoverable {
            self.dirty.clear();
            return Ok(0);
        }
        let Some(roots) = self.roots.clone() else {
            return Ok(0);
        };

        self.prune(session.now());
        let mut written = 0;
        for (address, scopes) in self.dirty.clone() {
            self.write_slot(session, &roots, address, &scopes).await?;
            self.dirty.remove(&address);
            written += 1;
        }
        Ok(written)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "slot CAS retry loop keeps fetch, merge, sealing, and conflict retry in one place"
    )]
    async fn write_slot(
        &self,
        session: &Session,
        roots: &RootKeys,
        address: SlotAddress,
        scopes: &BTreeSet<DropScope>,
    ) -> Result<()> {
        let locator = address.locator(&roots.locator);
        let slot_key = address.key(&roots.catalog);
        let authority = slot_authority(roots, address);

        for attempt in 0..3 {
            let existing = session.fetch(locator).await?;
            let (mut slot, generation) = if let Some(stored) = &existing {
                let decoded: CatalogSlot = fubix_proto::objects::open(
                    &stored.payload,
                    ObjectKind::CatalogSlot,
                    locator,
                    &slot_key,
                )?;
                (decoded.prune(session.now()), stored.generation)
            } else {
                // The first mutation creates generation one. Starting from the
                // public `empty()` value (already generation one) would seal a
                // brand-new mutable record at generation two.
                let mut uncreated = CatalogSlot::empty(self.version);
                uncreated.generation = 0;
                (uncreated, 0)
            };

            for scope in scopes {
                slot = match self.entries.get(scope) {
                    Some(descriptor)
                        if SlotAddress::for_drop(&roots.locator, *scope, descriptor.created_at)
                            == address =>
                    {
                        slot.upsert(descriptor.clone())
                            .map_err(|error| ClientError::Verification(error.to_string()))?
                    }
                    _ => slot.remove(*scope),
                };
            }
            // One catalog publication is one mutable-object CAS, regardless of how
            // many colliding descriptors or pruned entries were folded into it.
            // `upsert`/`remove` advance their standalone value, so normalize the
            // aggregate batch to the store's exact successor generation here.
            slot.generation = generation.checked_add(1).ok_or_else(|| {
                ClientError::Verification("catalog slot generation overflow".into())
            })?;

            let sealed = fubix_proto::objects::seal(
                ObjectHeader::new(
                    self.version,
                    ObjectKind::CatalogSlot,
                    0,
                    Discriminator::from_generation(slot.generation),
                ),
                locator,
                &slot_key,
                self.padding,
                existing
                    .as_ref()
                    .map_or(0, |stored| stored.payload.stored_len()),
                &slot,
            )?;

            // A slot lives only as long as its latest live descriptor, plus one
            // epoch of overlap for boundary scans. Empty removal slots become
            // short-lived authenticated tombstones and are collected promptly.
            let expiry = slot
                .descriptors
                .iter()
                .map(|entry| entry.absolute_max_expiry)
                .max()
                .unwrap_or_else(|| session.now())
                .saturating_add(Duration::from_secs(EPOCH_SECS));
            let authorities = vec![ServerAuthority {
                grant_id: fubix_proto::ids::ROOT_GRANT_ID,
                grant_hash: Digest::default(),
                envelope: None,
                parent_grant_hash: None,
                depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
                public_key: authority.public(),
                delegate_persona: Some(authority.public()),
                rights: Rights::CONTROLLER,
                valid_from: Timestamp::EPOCH,
                valid_until: expiry,
                quota: fubix_proto::objects::GrantQuota::CONTROLLER,
                revoked: false,
            }];

            let outcome = if existing.is_some() {
                session
                    .compare_and_swap(
                        fubix_proto::wire::Operation::CatalogCas,
                        locator,
                        generation,
                        None,
                        sealed,
                        Some(authorities),
                        &authority.signing_key(),
                        fubix_proto::ids::ROOT_GRANT_ID,
                        expiry,
                    )
                    .await
            } else {
                session
                    .create(
                        ObjectKind::CatalogSlot,
                        locator,
                        sealed,
                        authorities,
                        None,
                        &authority.signing_key(),
                        fubix_proto::ids::ROOT_GRANT_ID,
                        expiry,
                    )
                    .await
            };
            match outcome {
                Ok(_) => return Ok(()),
                Err(ClientError::Conflict) if attempt < 2 => {}
                Err(error) => return Err(error),
            }
        }
        Err(ClientError::Conflict)
    }

    fn mark_dirty(&mut self, scope: DropScope, created_at: Timestamp) {
        let Some(roots) = self.roots.as_ref() else {
            return;
        };
        let address = SlotAddress::for_drop(&roots.locator, scope, created_at);
        self.dirty.entry(address).or_default().insert(scope);
    }

    /// Rebuilds a Shelf from the Recovery Key alone.
    ///
    /// Probes the whole live slot grid. The cost is stated rather than hidden:
    /// [`SlotAddress::scan_size`] lookups, of which all but a handful miss, and a
    /// service watching one scan can group them (§11.3).
    ///
    /// Probes are issued in bounded batches. Unbounded concurrency would be a
    /// denial-of-service against the service and a distinctive burst on the wire;
    /// one at a time would take minutes. The browser build issues them singly,
    /// because it has one thread either way.
    #[expect(
        clippy::too_many_lines,
        reason = "native and WebAssembly scans share one audited recovery path"
    )]
    pub async fn recover(
        session: &Session,
        recovery: &RecoveryKey,
        now: Timestamp,
    ) -> Result<RecoveryReport> {
        let roots = recovery.roots();
        let mut shelf = Self::with(ShelfProfile::Recoverable, Some(recovery.roots()));
        let mut successful_slots = 0usize;
        let mut confirmed_absences = 0usize;
        let mut failed_probes = Vec::new();

        #[cfg(not(target_family = "wasm"))]
        {
            let addresses: Vec<SlotAddress> = SlotAddress::recovery_scan(now).collect();
            for window in addresses.chunks(RECOVERY_CONCURRENCY) {
                let mut tasks = tokio::task::JoinSet::new();
                for address in window {
                    let session = session.clone();
                    let locator = address.locator(&roots.locator);
                    let key = address.key(&roots.catalog);
                    let address = *address;
                    tasks.spawn(async move {
                        let result = match session.fetch(locator).await {
                            Ok(None) => ProbeResult::Absent,
                            Ok(Some(stored)) => match fubix_proto::objects::open::<CatalogSlot>(
                                &stored.payload,
                                ObjectKind::CatalogSlot,
                                locator,
                                &key,
                            ) {
                                Ok(slot) => ProbeResult::Slot(slot),
                                Err(_) => ProbeResult::Failed(
                                    RecoveryFailureKind::MalformedOccupiedRecord,
                                ),
                            },
                            Err(_) => ProbeResult::Failed(RecoveryFailureKind::Transport),
                        };
                        (address, result)
                    });
                }
                while let Some(joined) = tasks.join_next().await {
                    match joined {
                        Ok((address, ProbeResult::Slot(slot))) => {
                            successful_slots = successful_slots.saturating_add(1);
                            shelf.absorb(slot, now, address)?;
                        }
                        Ok((_, ProbeResult::Absent)) => {
                            confirmed_absences = confirmed_absences.saturating_add(1);
                        }
                        Ok((address, ProbeResult::Failed(kind))) => {
                            failed_probes.push(RecoveryFailure {
                                address: Some(address),
                                kind,
                            });
                        }
                        Err(_) => failed_probes.push(RecoveryFailure {
                            address: None,
                            kind: RecoveryFailureKind::Task,
                        }),
                    }
                }
            }
        }
        #[cfg(target_family = "wasm")]
        {
            // One thread, no runtime, and still concurrent: `join_all` polls a
            // bounded batch together, so the host issues that many requests at
            // once. A scan is thousands of round trips; serialising them turns a
            // core requirement into a minute of waiting.
            let addresses: Vec<SlotAddress> = SlotAddress::recovery_scan(now).collect();
            for window in addresses.chunks(RECOVERY_CONCURRENCY) {
                let probes = window
                    .iter()
                    .map(|address| {
                        let locator = address.locator(&roots.locator);
                        let key = address.key(&roots.catalog);
                        let address = *address;
                        async move {
                            let result = match session.fetch(locator).await {
                                Ok(None) => ProbeResult::Absent,
                                Ok(Some(stored)) => {
                                    match fubix_proto::objects::open::<CatalogSlot>(
                                        &stored.payload,
                                        ObjectKind::CatalogSlot,
                                        locator,
                                        &key,
                                    ) {
                                        Ok(slot) => ProbeResult::Slot(slot),
                                        Err(_) => ProbeResult::Failed(
                                            RecoveryFailureKind::MalformedOccupiedRecord,
                                        ),
                                    }
                                }
                                Err(_) => ProbeResult::Failed(RecoveryFailureKind::Transport),
                            };
                            (address, result)
                        }
                    })
                    .collect();
                for (address, result) in crate::join::join_all(probes).await {
                    match result {
                        ProbeResult::Slot(slot) => {
                            successful_slots = successful_slots.saturating_add(1);
                            shelf.absorb(slot, now, address)?;
                        }
                        ProbeResult::Absent => {
                            confirmed_absences = confirmed_absences.saturating_add(1);
                        }
                        ProbeResult::Failed(kind) => failed_probes.push(RecoveryFailure {
                            address: Some(address),
                            kind,
                        }),
                    }
                }
            }
        }
        let skipped_unavailable = shelf
            .authenticate_recovered_entries(session, recovery, now)
            .await?;
        Ok(RecoveryReport {
            shelf,
            successful_slots,
            confirmed_absences,
            skipped_unavailable,
            failed_probes,
        })
    }

    /// Folds a recovered slot's live descriptors into the Shelf.
    fn absorb(&mut self, slot: CatalogSlot, now: Timestamp, source: SlotAddress) -> Result<()> {
        for mut descriptor in slot.descriptors {
            if descriptor.is_live(now) {
                if self
                    .destructive_receipts
                    .get(&descriptor.scope)
                    .is_some_and(|receipt| {
                        receipt.operation == Operation::Delete
                            && !now.is_at_or_after(receipt.absolute_max_expiry)
                    })
                {
                    self.dirty
                        .entry(source)
                        .or_default()
                        .insert(descriptor.scope);
                    continue;
                }
                validate_descriptor_authorities(&descriptor)?;
                descriptor
                    .recovery_checkpoints
                    .extend(descriptor.checkpoint.take());
                descriptor.freshness = CheckpointFreshness::Unanchored;
                descriptor.created_at = creation_time(descriptor.absolute_max_expiry);
                let canonical = SlotAddress::for_drop(
                    &self.roots.as_ref().ok_or(ClientError::Tampered)?.locator,
                    descriptor.scope,
                    descriptor.created_at,
                );
                if source != canonical {
                    self.dirty
                        .entry(source)
                        .or_default()
                        .insert(descriptor.scope);
                }
                canonicalize_checkpoints(&mut descriptor.recovery_checkpoints)?;
                self.merge_entry(descriptor)?;
            }
        }
        Ok(())
    }

    async fn authenticate_recovered_entries(
        &mut self,
        session: &Session,
        recovery: &RecoveryKey,
        now: Timestamp,
    ) -> Result<usize> {
        let scopes: Vec<_> = self.entries.keys().copied().collect();
        let mut skipped_unavailable = 0usize;
        for scope in scopes {
            let descriptor = self
                .entries
                .get(&scope)
                .cloned()
                .ok_or(ClientError::Tampered)?;
            let mut authorities = descriptor.authorities.clone();
            authorities.sort_unstable_by_key(|authority| {
                core::cmp::Reverse((
                    authority.rights.contains(Rights::CONTROLLER),
                    authority.rights.bits().count_ones(),
                ))
            });
            let mut authenticated = None;
            for authority in authorities {
                let capability = Capability::parse(&authority.capability)?;
                let persona = recovery.roots().persona(scope);
                match crate::drop::Drop::open_checked_many(
                    session,
                    capability,
                    persona,
                    descriptor.recovery_checkpoints.clone(),
                )
                .await
                {
                    Ok(drop) => {
                        authenticated = Some(drop);
                        break;
                    }
                    Err(ClientError::Unauthorized | ClientError::Unavailable) => {}
                    Err(error) => return Err(error),
                }
            }
            let Some(drop) = authenticated else {
                // An expired, deleted, or revoked Drop must not abort recovery
                // for all other healthy Drops in the Shelf. Remove the dead
                // descriptor locally and schedule its slot for cleanup.
                if let Some(removed) = self.entries.remove(&scope) {
                    self.mark_dirty(scope, removed.created_at);
                }
                skipped_unavailable = skipped_unavailable.saturating_add(1);
                continue;
            };
            self.record_authenticated(&drop.authenticated_observation()?, now)?;
            if let Some(entry) = self.entries.get_mut(&scope)
                && entry.freshness != CheckpointFreshness::WitnessAnchored
            {
                // The catalog and the Drop were both served by the same mutable
                // service. This establishes ancestry, not independent freshness.
                entry.freshness = CheckpointFreshness::Unanchored;
            }
        }
        Ok(skipped_unavailable)
    }

    /// The number of lookups a recovery scan performs, for the interface to state
    /// before starting one.
    pub const fn recovery_scan_size() -> u64 {
        SlotAddress::scan_size()
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn creation_time(absolute_max_expiry: Timestamp) -> Timestamp {
    Timestamp::from_secs(
        absolute_max_expiry
            .as_secs()
            .saturating_sub(MAX_LIFETIME.as_secs()),
    )
    .coarse()
}

fn catalog_authority(capability: &Capability) -> CatalogAuthority {
    CatalogAuthority {
        rights: capability.rights,
        grant_id: capability
            .authority
            .as_ref()
            .map_or(fubix_proto::ids::ROOT_GRANT_ID, |authority| authority.grant),
        capability: capability.to_fragment(),
    }
}

fn validate_authority(
    authority: &CatalogAuthority,
    scope: DropScope,
    head_locator: fubix_proto::ids::Locator,
) -> Result<()> {
    let capability = Capability::parse(&authority.capability)?;
    let grant_id = capability
        .authority
        .as_ref()
        .map_or(fubix_proto::ids::ROOT_GRANT_ID, |value| value.grant);
    if capability.scope != scope
        || capability.head_locator()? != head_locator
        || capability.rights != authority.rights
        || grant_id != authority.grant_id
    {
        return Err(ClientError::Verification(
            "catalog authority does not match its capability".into(),
        ));
    }
    Ok(())
}

fn validate_descriptor_authorities(descriptor: &CatalogDescriptor) -> Result<()> {
    if descriptor.authorities.is_empty() {
        return Err(ClientError::Verification(
            "catalog descriptor has no capability".into(),
        ));
    }
    for authority in &descriptor.authorities {
        validate_authority(authority, descriptor.scope, descriptor.head_locator)?;
    }
    Ok(())
}

fn merge_authorities(
    mut retained: Vec<CatalogAuthority>,
    incoming: impl IntoIterator<Item = CatalogAuthority>,
    scope: DropScope,
    head_locator: fubix_proto::ids::Locator,
) -> Result<Vec<CatalogAuthority>> {
    for authority in incoming {
        validate_authority(&authority, scope, head_locator)?;
        if !retained.contains(&authority) {
            retained.push(authority);
        }
    }
    retained.sort_unstable_by(|left, right| {
        left.grant_id
            .cmp(&right.grant_id)
            .then_with(|| left.rights.cmp(&right.rights))
            .then_with(|| left.capability.cmp(&right.capability))
    });
    retained.dedup();
    Ok(retained)
}

fn reject_equal_generation_fork(left: &Checkpoint, right: &Checkpoint) -> Result<()> {
    if left.generation == right.generation
        && (left.manifest_digest != right.manifest_digest
            || left.authority_commitment != right.authority_commitment)
    {
        return Err(ClientError::Verification(
            "catalog checkpoints conflict at the same generation".into(),
        ));
    }
    Ok(())
}

fn canonicalize_checkpoints(checkpoints: &mut Vec<Checkpoint>) -> Result<()> {
    checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
    for pair in checkpoints.windows(2) {
        reject_equal_generation_fork(&pair[0], &pair[1])?;
    }
    checkpoints.dedup();
    Ok(())
}

/// The per-slot authorization identity.
///
/// Derived per slot rather than shared, so no two slots present the same public
/// key to the service and the grid carries no cross-slot linkage (`A-04`).
fn slot_authority(roots: &RootKeys, address: SlotAddress) -> AuthoritySeed {
    AuthoritySeed::from_secret(kdf::derive::<32>(
        &roots.locator,
        &[
            fubix_proto::labels::CATALOG_AUTHORITY_SEED,
            &address.epoch.to_be_bytes(),
            &address.index.to_be_bytes(),
        ],
    ))
}

/// Seals a Shelf for export (Profile L's recovery path).
pub fn export(shelf: &Shelf, key: &SymmetricKey) -> Result<Vec<u8>> {
    let mut writer = fubix_proto::codec::Writer::with_capacity(4096);
    let mut export = writer.map(3);
    {
        let mut list = export.key(1).array(shelf.entries.len());
        for descriptor in shelf.entries.values() {
            fubix_proto::codec::Encode::encode(descriptor, list.item());
        }
        list.finish();
    }
    {
        let mut slots = export.key(2).array(shelf.dirty.len());
        for (address, scopes) in &shelf.dirty {
            let mut slot = slots.item().map(3);
            slot.key(1).uint(address.epoch);
            slot.key(2).uint(u64::from(address.index));
            let mut encoded_scopes = slot.key(3).array(scopes.len());
            for scope in scopes {
                fubix_proto::codec::Encode::encode(scope, encoded_scopes.item());
            }
            encoded_scopes.finish();
            slot.finish();
        }
        slots.finish();
    }
    {
        let mut receipts = export.key(3).array(shelf.destructive_receipts.len());
        for (scope, receipt) in &shelf.destructive_receipts {
            let mut item = receipts.item().map(2);
            fubix_proto::codec::Encode::encode(scope, item.key(1));
            fubix_proto::codec::Encode::encode(receipt, item.key(2));
            item.finish();
        }
        receipts.finish();
    }
    export.finish();
    let framed = fubix_proto::compress::compress(&writer.into_vec());
    let padded = fubix_proto::padding::pad(Profile::PowerOfTwo, &framed)?;
    Ok(fubix_proto::crypto::aead::seal(
        key,
        fubix_proto::labels::SHELF_EXPORT_AAD,
        &padded,
    )?)
}

/// Opens an exported Shelf.
///
/// Fails closed: an export that does not authenticate is an error, never an empty
/// Shelf (§6.2.19).
pub fn import(
    bytes: &[u8],
    key: &SymmetricKey,
    profile: ShelfProfile,
    roots: Option<RootKeys>,
) -> Result<Shelf> {
    let padded = fubix_proto::crypto::aead::open(key, fubix_proto::labels::SHELF_EXPORT_AAD, bytes)
        .map_err(|_| ClientError::ShelfCorrupt)?;
    let framed = fubix_proto::padding::unpad(&padded).map_err(|_| ClientError::ShelfCorrupt)?;
    let plaintext =
        fubix_proto::compress::decompress(framed).map_err(|_| ClientError::ShelfCorrupt)?;

    let (descriptors, dirty, destructive_receipts) = decode_shelf_plaintext(&plaintext, true)
        .or_else(|_| decode_shelf_plaintext(&plaintext, false))?;

    let mut shelf = Shelf::with(profile, roots);
    for descriptor in descriptors {
        shelf.entries.insert(descriptor.scope, descriptor);
    }
    shelf.dirty = dirty;
    shelf.destructive_receipts = destructive_receipts;
    Ok(shelf)
}

type DecodedShelf = (
    Vec<CatalogDescriptor>,
    BTreeMap<SlotAddress, BTreeSet<DropScope>>,
    BTreeMap<DropScope, DestructiveReceipt>,
);

fn decode_shelf_plaintext(plaintext: &[u8], with_receipts: bool) -> Result<DecodedShelf> {
    let mut reader = fubix_proto::codec::Reader::new(plaintext);
    let mut export = reader.map().map_err(|_| ClientError::ShelfCorrupt)?;
    let descriptors: Vec<CatalogDescriptor> = export
        .key(1)
        .and_then(|value| value.array(4096))
        .and_then(|array| array.collect(fubix_proto::codec::Decode::decode))
        .map_err(|_| ClientError::ShelfCorrupt)?;
    let mut dirty = BTreeMap::new();
    let encoded_dirty = export
        .key(2)
        .and_then(|value| value.array(8192))
        .and_then(|array| {
            array.collect(|value| {
                let mut encoded = value.map()?;
                let epoch = encoded.key(1)?.uint()?;
                let index = encoded.key(2)?.u16()?;
                if index >= fubix_proto::objects::catalog::SLOTS_PER_EPOCH {
                    return Err(fubix_proto::codec::CodecError::Invalid(
                        "catalog slot index is out of range",
                    ));
                }
                let scopes = encoded
                    .key(3)?
                    .array(4096)?
                    .collect(fubix_proto::codec::Decode::decode)?;
                encoded.end()?;
                Ok((SlotAddress { epoch, index }, scopes))
            })
        })
        .map_err(|_| ClientError::ShelfCorrupt)?;
    for (address, scopes) in encoded_dirty {
        dirty.insert(address, scopes.into_iter().collect());
    }
    let mut destructive_receipts = BTreeMap::new();
    if with_receipts {
        let encoded = export
            .key(3)
            .and_then(|value| value.array(4096))
            .and_then(|array| {
                array.collect(|value| {
                    let mut item = value.map()?;
                    let scope = fubix_proto::codec::Decode::decode(item.key(1)?)?;
                    let receipt = fubix_proto::codec::Decode::decode(item.key(2)?)?;
                    item.end()?;
                    Ok((scope, receipt))
                })
            })
            .map_err(|_| ClientError::ShelfCorrupt)?;
        for (scope, receipt) in encoded {
            if destructive_receipts.insert(scope, receipt).is_some() {
                return Err(ClientError::ShelfCorrupt);
            }
        }
    }
    export.end().map_err(|_| ClientError::ShelfCorrupt)?;
    reader.finish().map_err(|_| ClientError::ShelfCorrupt)?;
    Ok((descriptors, dirty, destructive_receipts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::ids::RequestNonce;
    use fubix_proto::keys::DropSecrets;
    use fubix_proto::objects::{AttributionMode, GrantRecord};
    use fubix_proto::time::{Duration, Lifetime};
    use fubix_proto::wire::{PurgeManifest, purge_target_set_hash};

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);

    fn head(now: Timestamp, api: fubix_proto::crypto::VerifyingKey) -> HeadState {
        let lifetime = Lifetime::new(now);
        HeadState::initial(
            Version::CURRENT,
            lifetime,
            now.saturating_add(Duration::from_days(30)),
            AttributionMode::Audit,
            Profile::PowerOfTwo,
            GrantRecord::root(api, api, lifetime.absolute_max_expiry()),
        )
    }

    fn recorded(shelf: &mut Shelf) -> (Capability, HeadState) {
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root.clone(),
            secrets.authority.clone(),
        );
        let head = head(NOW, secrets.authority.public());
        shelf
            .record(&capability, &head, head.checkpoint_digest(), NOW)
            .unwrap();
        (capability, head)
    }

    #[test]
    fn an_ephemeral_shelf_records_nothing() {
        let mut shelf = Shelf::ephemeral();
        recorded(&mut shelf);
        assert!(shelf.is_empty());
        assert_eq!(shelf.profile(), ShelfProfile::Ephemeral);
        assert!(!shelf.profile().recovers_from_root());
    }

    #[test]
    fn terminal_delete_receipt_survives_export_and_blocks_resurrection() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::local_only(&recovery);
        let (capability, head) = recorded(&mut shelf);
        let receipt = DestructiveReceipt {
            operation: Operation::Delete,
            locator: capability.head_locator().unwrap(),
            expected_generation: head.generation,
            expected_manifest: head.checkpoint_digest(),
            manifest: PurgeManifest {
                operation_id: RequestNonce::from_bytes([0xA1; 16]),
                target_set_hash: purge_target_set_hash(&[]),
                total_targets: 0,
                batch_count: 0,
            },
            request_commitment: Digest::from_bytes([0xA2; 32]),
            absolute_max_expiry: head.absolute_max_expiry,
            target_count: 0,
            removed_count: 0,
            missing_count: 0,
            terminal_manifest: purge_target_set_hash(&[]),
        };
        shelf
            .anchor_destructive_receipt(capability.scope, &capability, receipt)
            .unwrap();
        assert!(shelf.get(capability.scope).is_none());

        let key = SymmetricKey::new([0xA3; 32]);
        let sealed = export(&shelf, &key).unwrap();
        let mut restored = import(
            &sealed,
            &key,
            ShelfProfile::LocalOnly,
            Some(recovery.roots()),
        )
        .unwrap();
        assert_eq!(
            restored.destructive_receipt(capability.scope),
            Some(&receipt)
        );
        assert!(matches!(
            restored.record(&capability, &head, head.checkpoint_digest(), NOW),
            Err(ClientError::Verification(_))
        ));
    }

    /// §6.2.30: a read-only capability must be a first-class Shelf entry.
    #[test]
    fn read_only_entries_are_recorded() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::local_only(&recovery);
        let secrets = DropSecrets::generate().unwrap();
        let owner = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root.clone(),
            secrets.authority.clone(),
        );
        let reader = owner.to_read_only(0).unwrap();
        let head = head(NOW, secrets.authority.public());

        shelf
            .record(&reader, &head, head.checkpoint_digest(), NOW)
            .unwrap();
        let entry = shelf.get(secrets.scope).unwrap();
        assert_eq!(entry.best_authority().unwrap().rights, Rights::READER);
        assert!(!entry.best_authority().unwrap().capability.is_empty());
    }

    /// §6.2.31: the recorded horizon is the Drop's real one.
    #[test]
    fn entries_carry_the_real_lifetime() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (capability, head) = recorded(&mut shelf);
        let entry = shelf.get(capability.scope).unwrap();
        assert_eq!(entry.expiry, head.expiry);
        assert_eq!(entry.absolute_max_expiry, head.absolute_max_expiry);
        assert_eq!(entry.absolute_max_expiry, NOW.saturating_add(MAX_LIFETIME));
        assert!(entry.is_live(NOW));
    }

    #[test]
    fn reopening_preserves_annotations_creation_epoch_and_old_slot_work() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (capability, head) = recorded(&mut shelf);
        shelf.annotate(
            capability.scope,
            Some("kept title".into()),
            vec!["kept-tag".into()],
        );
        let original = shelf.get(capability.scope).unwrap().clone();
        let old_address = SlotAddress::for_drop(
            &shelf.roots.as_ref().unwrap().locator,
            capability.scope,
            original.created_at,
        );

        let later = NOW.saturating_add(Duration::from_days(8));
        shelf
            .record(&capability, &head, head.checkpoint_digest(), later)
            .unwrap();
        let reopened = shelf.get(capability.scope).unwrap();
        assert_eq!(reopened.title.as_deref(), Some("kept title"));
        assert_eq!(reopened.tags, vec!["kept-tag"]);
        assert_eq!(reopened.created_at, original.created_at);
        assert!(shelf.dirty.contains_key(&old_address));
    }

    #[test]
    fn recovered_catalog_merge_never_downgrades_authority_or_local_metadata() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (owner, _) = recorded(&mut shelf);
        shelf.annotate(
            owner.scope,
            Some("local title".into()),
            vec!["local-tag".into()],
        );
        let mut recovered = shelf.get(owner.scope).unwrap().clone();
        recovered.authorities = vec![catalog_authority(&owner.to_read_only(0).unwrap())];
        recovered.title = Some("remote title".into());
        recovered.tags = vec!["remote-tag".into()];

        shelf.merge_entry(recovered).unwrap();
        let merged = shelf.get(owner.scope).unwrap();
        assert!(
            merged
                .authorities
                .iter()
                .any(|authority| authority.rights == Rights::CONTROLLER)
        );
        assert!(
            merged
                .authorities
                .iter()
                .any(|authority| authority.rights == Rights::READER)
        );
        assert_eq!(merged.title.as_deref(), Some("local title"));
        assert_eq!(merged.tags, vec!["local-tag"]);
    }

    #[test]
    fn recovered_equal_generation_checkpoint_fork_is_a_hard_error() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (owner, _) = recorded(&mut shelf);
        let mut recovered = shelf.get(owner.scope).unwrap().clone();
        recovered.checkpoint.as_mut().unwrap().manifest_digest =
            fubix_proto::crypto::Digest::from_bytes([0x7f; 32]);

        assert!(matches!(
            shelf.merge_entry(recovered),
            Err(ClientError::Verification(_))
        ));
    }

    /// §5.2.3: a local checkpoint is what makes a rollback detectable.
    #[test]
    fn raw_checkpoint_updates_cannot_assert_unproved_forward_ancestry() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (capability, mut head) = recorded(&mut shelf);

        head.generation = 9;
        let manifest = head.checkpoint_digest();
        shelf.entries.get_mut(&capability.scope).unwrap().checkpoint =
            Some(Shelf::checkpoint(&head, manifest, NOW));

        let mut rolled_back = head.clone();
        rolled_back.generation = 4;
        let error = shelf
            .observe(
                &rolled_back,
                rolled_back.checkpoint_digest(),
                capability.scope,
                NOW,
            )
            .unwrap_err();
        assert!(matches!(error, ClientError::Verification(_)));

        // A raw higher generation is also refused: generation alone is not
        // ancestry evidence.
        head.generation = 10;
        let error = shelf
            .observe(&head, manifest, capability.scope, NOW)
            .unwrap_err();
        assert!(matches!(error, ClientError::Verification(_)));
        assert_eq!(
            shelf
                .get(capability.scope)
                .unwrap()
                .checkpoint
                .as_ref()
                .unwrap()
                .generation,
            9
        );
    }

    #[test]
    fn pruning_removes_only_entries_that_cannot_still_exist() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (capability, _) = recorded(&mut shelf);
        assert_eq!(shelf.prune(NOW), 0);
        assert_eq!(shelf.prune(NOW.saturating_add(MAX_LIFETIME)), 1);
        assert!(shelf.get(capability.scope).is_none());
    }

    #[test]
    fn slot_authorities_differ_per_slot_and_per_shelf() {
        let first = RecoveryKey::generate().unwrap().roots();
        let second = RecoveryKey::generate().unwrap().roots();
        let a = SlotAddress {
            epoch: 2_800,
            index: 1,
        };
        let b = SlotAddress {
            epoch: 2_800,
            index: 2,
        };
        assert_ne!(
            slot_authority(&first, a).public(),
            slot_authority(&first, b).public()
        );
        assert_ne!(
            slot_authority(&first, a).public(),
            slot_authority(&second, a).public()
        );
        assert_eq!(
            slot_authority(&first, a).public(),
            slot_authority(&first, a).public()
        );
    }

    #[test]
    fn exports_round_trip_and_fail_closed_on_tampering() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::local_only(&recovery);
        let (capability, _) = recorded(&mut shelf);
        let key = SymmetricKey::new([3; 32]);

        let exported = export(&shelf, &key).unwrap();
        let imported = import(&exported, &key, ShelfProfile::LocalOnly, None).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(
            imported.get(capability.scope).unwrap().scope,
            capability.scope
        );
        assert_eq!(
            imported.dirty, shelf.dirty,
            "the exact dirty-slot journal must survive restart"
        );

        // §6.2.19: a corrupted export is an error, never an empty Shelf.
        let mut corrupted = exported.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        assert!(matches!(
            import(&corrupted, &key, ShelfProfile::LocalOnly, None),
            Err(ClientError::ShelfCorrupt)
        ));
        assert!(matches!(
            import(
                &exported,
                &SymmetricKey::new([4; 32]),
                ShelfProfile::LocalOnly,
                None
            ),
            Err(ClientError::ShelfCorrupt)
        ));
    }

    #[test]
    fn the_scan_size_is_stated_before_a_scan_begins() {
        assert_eq!(Shelf::recovery_scan_size(), 27 * 256);
    }

    #[test]
    fn annotation_and_forgetting_are_local_only() {
        let recovery = RecoveryKey::generate().unwrap();
        let mut shelf = Shelf::recoverable(&recovery);
        let (capability, _) = recorded(&mut shelf);
        shelf.annotate(capability.scope, Some("notes".into()), vec!["work".into()]);
        assert_eq!(
            shelf.get(capability.scope).unwrap().title.as_deref(),
            Some("notes")
        );
        shelf.forget(capability.scope);
        assert!(shelf.get(capability.scope).is_none());
    }
}
