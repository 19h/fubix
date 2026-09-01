//! The store facade: sharding, the async read path, and background collection.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fubix_proto::codec::Decode as _;
use fubix_proto::crypto::hash;
use fubix_proto::ids::Locator;
use fubix_proto::objects::SealedObject;
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{DestructiveReceipt, MAX_PURGE_TARGETS, StoredObject};

use crate::command::{CasCommand, CreateCommand, PurgeCommand};
use crate::engine::{
    CollectReport, ConsistencyReport, InvitationClaim, PurgeExecution, PurgeTargetReport,
};
use crate::error::{Result, StoreError};
use crate::record::{Burial, ObjectRecord, Outcome};
use crate::shard::{Counters, Shard, ShardConfig};
use redb::ReadableDatabase as _;

/// Default number of shards.
///
/// Locators are uniformly random, so the distribution is even without tuning;
/// the number only needs to exceed the number of cores that will contend for the
/// writer.
pub const DEFAULT_SHARDS: usize = 8;

/// Default number of mutations coalesced into one durable commit.
pub const DEFAULT_MAX_BATCH: usize = 256;

/// Default depth of a shard's write queue, which is also its backpressure point.
pub const DEFAULT_QUEUE_DEPTH: usize = 1024;

/// Default page cache per shard.
pub const DEFAULT_CACHE_BYTES: usize = 64 << 20;

/// How a store is opened.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Directory holding the shard databases.
    pub path: PathBuf,
    /// Number of shards. Must be a power of two so that shard selection is a mask.
    pub shards: usize,
    /// Largest number of mutations coalesced into one commit.
    pub max_batch: usize,
    /// Depth of each shard's write queue.
    pub queue_depth: usize,
    /// Page cache per shard, in bytes.
    pub cache_bytes: usize,
    /// Whether each commit is fsynced.
    ///
    /// `true` in every deployment. `false` exists for tests, where the property
    /// under test is the state machine rather than the disk.
    pub durable: bool,
    /// Whether to repair cross-table inconsistencies at startup.
    pub repair_on_open: bool,
}

impl StoreConfig {
    /// A configuration rooted at `path` with the defaults above.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            shards: DEFAULT_SHARDS,
            max_batch: DEFAULT_MAX_BATCH,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            cache_bytes: DEFAULT_CACHE_BYTES,
            durable: true,
            repair_on_open: true,
        }
    }

    fn validate(&self) -> Result<()> {
        if self.shards == 0 || !self.shards.is_power_of_two() {
            return Err(StoreError::Config("shard count must be a power of two"));
        }
        if self.shards > 1024 {
            return Err(StoreError::Config("shard count must not exceed 1024"));
        }
        if self.max_batch == 0 {
            return Err(StoreError::Config("batch size must be at least one"));
        }
        if self.queue_depth == 0 {
            return Err(StoreError::Config("queue depth must be at least one"));
        }
        Ok(())
    }
}

/// A fetched object, before it is turned into a protocol response.
///
/// The payload stays as bytes here so that the read path performs exactly one
/// copy out of the database; decoding it into a [`SealedObject`] is the caller's
/// choice, and a caller that only needs the metadata never pays for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedObject {
    /// The object's metadata.
    pub record: ObjectRecord,
    /// The canonical encoding of the sealed payload.
    pub payload: Vec<u8>,
}

impl FetchedObject {
    /// Converts into the protocol's fetch response.
    pub fn into_wire(self) -> Result<StoredObject> {
        let payload =
            SealedObject::from_canonical(&self.payload).map_err(|_| StoreError::Corrupt {
                context: "sealed payload",
            })?;
        Ok(StoredObject {
            kind: self.record.kind,
            generation: self.record.generation,
            created_at: self.record.created_at,
            updated_at: self.record.updated_at,
            expiry: self.record.expiry,
            absolute_max_expiry: self.record.absolute_max_expiry,
            payload,
            // The exact list is committed by the signed Head manifest. Object
            // expiry is enforced independently on every operation and must not
            // be represented by mutating authenticated authority evidence.
            authorities: self.record.authorities,
        })
    }
}

/// A point-in-time reading of the store's counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Fetches served.
    pub fetches: u64,
    /// Fetches that found a live object.
    pub fetch_hits: u64,
    /// Mutations applied.
    pub mutations: u64,
    /// Mutations answered with the uniform unavailable outcome.
    pub unavailable: u64,
    /// Mutations rejected with a specific code.
    pub rejected: u64,
    /// Durable commits performed.
    pub commits: u64,
    /// Jobs coalesced across all commits.
    pub batched_jobs: u64,
    /// Objects reclaimed by the collector.
    pub collected: u64,
}

impl Stats {
    /// Mean number of mutations per durable commit.
    pub fn mean_batch_size(&self) -> f64 {
        if self.commits == 0 {
            return 0.0;
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "diagnostic ratio, not an exact value"
        )]
        {
            self.batched_jobs as f64 / self.commits as f64
        }
    }
}

/// A sharded, transactional, durable object store.
#[derive(Debug)]
pub struct Store {
    shards: Box<[Shard]>,
    mask: usize,
    counters: Arc<Counters>,
}

impl Store {
    /// Opens (or creates) a store rooted at `config.path`.
    pub fn open(config: &StoreConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.path).map_err(|source| StoreError::Open {
            path: config.path.clone(),
            source,
        })?;

        let counters = Arc::new(Counters::default());
        let shard_config = ShardConfig {
            queue_depth: config.queue_depth,
            max_batch: config.max_batch,
            durable: config.durable,
            cache_bytes: config.cache_bytes,
        };

        let mut shards = Vec::with_capacity(config.shards);
        for index in 0..config.shards {
            let path = shard_path(&config.path, index);
            shards.push(Shard::open(index, &path, shard_config, &counters)?);
        }

        let store = Self {
            shards: shards.into_boxed_slice(),
            mask: config.shards.saturating_sub(1),
            counters,
        };
        Ok(store)
    }

    /// Number of shards.
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Selects the shard owning `locator`.
    ///
    /// Locators are HMAC outputs, so any bits are as good as any other; taking
    /// the leading two bytes keeps selection to one load and one mask.
    fn shard_index(&self, locator: Locator) -> usize {
        let bytes = locator.to_bytes();
        usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) & self.mask
    }

    fn shard(&self, locator: Locator) -> &Shard {
        let index = self.shard_index(locator);
        self.shards.get(index).unwrap_or_else(|| {
            // `mask` is `len - 1` for a power-of-two `len`, so this is unreachable.
            #[expect(clippy::indexing_slicing, reason = "index is masked into range")]
            &self.shards[0]
        })
    }

    /// Fetches an object, treating expired as missing.
    ///
    /// The read runs on a blocking thread. redb reads are memory-mapped and
    /// usually served from the page cache, but "usually" is not a property an
    /// async runtime can rely on: a cold read is a page fault, and a page fault
    /// on a runtime worker stalls every task sharing it.
    pub async fn fetch(&self, locator: Locator, now: Timestamp) -> Result<Option<FetchedObject>> {
        let found = self.fetch_raw(locator, now).await?;
        let Some(found) = found else { return Ok(None) };
        if let Some(anchor) = found.record.control_anchor {
            let Some(group) = self.fetch_raw(anchor, now).await? else {
                return Ok(None);
            };
            if group.record.kind != fubix_proto::objects::ObjectKind::Head
                || group.record.created_at != found.record.created_at
                || group.record.absolute_max_expiry != found.record.absolute_max_expiry
            {
                return Ok(None);
            }
        }
        Ok(Some(found))
    }

    async fn fetch_raw(&self, locator: Locator, now: Timestamp) -> Result<Option<FetchedObject>> {
        let database = self.shard(locator).database();
        let counters = Arc::clone(&self.counters);
        tokio::task::spawn_blocking(move || {
            let txn = database.begin_read()?;
            let found = crate::engine::fetch(&txn, locator, now)?;
            counters.fetches.fetch_add(1, Ordering::Relaxed);
            if found.is_some() {
                counters.fetch_hits.fetch_add(1, Ordering::Relaxed);
            }
            Ok(found.map(|(record, payload)| FetchedObject { record, payload }))
        })
        .await
        .map_err(|_| StoreError::WriterUnavailable)?
    }

    /// Creates a new object.
    pub fn create(
        &self,
        command: CreateCommand,
    ) -> Pin<Box<dyn Future<Output = Result<Outcome>> + Send + '_>> {
        Box::pin(async move {
            if let Some(anchor) = command.control_anchor {
                let Some(permit) = self.shard(anchor).authorize_child(command.clone()).await?
                else {
                    return Ok(Outcome::Unavailable);
                };
                if let Some(grant) = permit.grant_envelope.as_ref() {
                    let invitation = grant.offer.invitation.invitation_id;
                    let claim_locator = Locator::from_bytes(
                        hash::tagged(
                            fubix_proto::labels::INVITATION_CLAIM,
                            &[invitation.as_bytes()],
                        )
                        .to_bytes(),
                    );
                    let claimed = self
                        .shard(claim_locator)
                        .claim_invitation(
                            invitation,
                            InvitationClaim {
                                anchor,
                                grant: grant.hash(),
                                expires_at: permit
                                    .absolute_max_expiry
                                    .max(grant.offer.invitation.expiry),
                            },
                        )
                        .await?;
                    if !claimed {
                        if !self
                            .shard(anchor)
                            .cancel_child_authorization(permit)
                            .await?
                        {
                            return Err(StoreError::Corrupt {
                                context: "failed Invitation claim reservation cleanup",
                            });
                        }
                        return Ok(Outcome::Unavailable);
                    }
                }
                let child = command.locator;
                let body = permit.child_body_hash;
                let now = command.now;
                let cleanup_permit = permit.clone();
                let outcome = self
                    .shard(command.shard_key())
                    .create_authorized_child(command, permit)
                    .await?;
                let confirmed = if outcome.is_accepted() {
                    self.shard(anchor)
                        .confirm_child(anchor, child, body, now)
                        .await?
                } else {
                    false
                };
                if outcome.is_accepted() && !confirmed {
                    return Err(StoreError::Corrupt {
                        context: "persisted child permit confirmation",
                    });
                }
                if !outcome.is_accepted()
                    && !self
                        .shard(anchor)
                        .cancel_child_authorization(cleanup_permit)
                        .await?
                {
                    return Err(StoreError::Corrupt {
                        context: "failed child reservation cleanup after target refusal",
                    });
                }
                return Ok(outcome);
            }
            self.shard(command.shard_key()).create(command).await
        })
    }

    /// Applies a compare-and-swap update.
    pub async fn compare_and_swap(&self, command: CasCommand) -> Result<Outcome> {
        self.shard(command.shard_key())
            .compare_and_swap(command)
            .await
    }

    /// Purges or deletes objects.
    ///
    /// Authorization is first committed against the current, generation-bound
    /// Head on its own shard. Only an accepted request is then dispatched as an
    /// internal target-removal job, and every target must carry that exact stable
    /// control anchor. Any unaccounted target fails the request; partial success
    /// is never reported as complete, and tombstones make retries idempotent.
    pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
        let primary_index = self.shard_index(command.shard_key());
        let Some(primary) = self.shards.get(primary_index) else {
            return Err(StoreError::Config("primary shard is unavailable"));
        };
        let authorization = primary.authorize_purge(command).await?;
        let outcome = authorization.outcome;
        if matches!(outcome, Outcome::Terminal(_)) {
            return Ok(outcome);
        }
        if !outcome.is_accepted() {
            return Ok(outcome);
        }
        let execution = authorization.execution.ok_or(StoreError::Corrupt {
            context: "accepted purge without durable execution state",
        })?;

        Ok(Outcome::Terminal(self.drive_purge(execution).await?))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the driver keeps batch dispatch, durable progress, race reconciliation, and receipt checks visible in one state-machine loop"
    )]
    async fn drive_purge(&self, mut execution: PurgeExecution) -> Result<DestructiveReceipt> {
        let primary_index = self.shard_index(execution.anchor);
        let primary = self
            .shards
            .get(primary_index)
            .ok_or(StoreError::Config("primary shard is unavailable"))?;
        // Every dispatch starts from a fully validated durable record. This is
        // both restart recovery and the fail-closed boundary for corrupted
        // operation bytes; no target side effect may precede it.
        let current = primary
            .purge_execution(execution.anchor, execution.manifest.operation_id)
            .await?
            .ok_or(StoreError::Corrupt {
                context: "purge operation disappeared before execution",
            })?;
        if !current.same_operation(&execution) {
            return Err(StoreError::Corrupt {
                context: "purge operation identity changed before execution",
            });
        }
        execution = current;
        if execution.terminal {
            let receipt = execution.receipt();
            if !receipt.accounting_valid() {
                return Err(StoreError::Corrupt {
                    context: "terminal purge receipt has invalid accounting",
                });
            }
            return Ok(receipt);
        }
        loop {
            let start = execution.next_index as usize;
            if start > execution.targets.len() {
                return Err(StoreError::Corrupt {
                    context: "purge cursor exceeds target inventory",
                });
            }
            let end = start
                .saturating_add(MAX_PURGE_TARGETS)
                .min(execution.targets.len());
            let batch = execution.targets[start..end].to_vec();
            let mut grouped = std::collections::BTreeMap::<usize, Vec<Locator>>::new();
            for target in &batch {
                grouped
                    .entry(self.shard_index(*target))
                    .or_default()
                    .push(*target);
            }
            let cause = if execution.operation == fubix_proto::wire::Operation::Delete {
                Burial::Deleted
            } else {
                Burial::Purged
            };
            let mut report = PurgeTargetReport::default();
            for (index, targets) in grouped {
                let shard = self
                    .shards
                    .get(index)
                    .ok_or(StoreError::Config("target shard is unavailable"))?;
                report.merge(
                    shard
                        .purge_operation_targets(
                            execution.anchor,
                            execution.manifest.operation_id,
                            targets,
                            execution.authorized_at,
                            cause,
                            execution.absolute_max_expiry,
                        )
                        .await?,
                )?;
            }
            if !primary
                .complete_purge_batch(
                    execution.clone(),
                    batch.clone(),
                    report.removed_count,
                    report.missing_count,
                )
                .await?
            {
                let current = primary
                    .purge_execution(execution.anchor, execution.manifest.operation_id)
                    .await?
                    .ok_or(StoreError::Corrupt {
                        context: "purge operation disappeared during execution",
                    })?;
                if !current.same_operation(&execution) {
                    return Err(StoreError::Corrupt {
                        context: "purge operation identity changed during execution",
                    });
                }
                if current.terminal {
                    let receipt = current.receipt();
                    if !receipt.accounting_valid() {
                        return Err(StoreError::Corrupt {
                            context: "terminal purge receipt has invalid accounting",
                        });
                    }
                    return Ok(receipt);
                }
                execution = current;
                continue;
            }
            execution.next_index = u32::try_from(end).map_err(|_| StoreError::Corrupt {
                context: "purge cursor exceeds u32",
            })?;
            execution.removed_count = execution
                .removed_count
                .checked_add(report.removed_count)
                .ok_or(StoreError::Corrupt {
                    context: "purge removed count overflow",
                })?;
            execution.missing_count = execution
                .missing_count
                .checked_add(report.missing_count)
                .ok_or(StoreError::Corrupt {
                    context: "purge missing count overflow",
                })?;
            if end == execution.targets.len() {
                execution.terminal = true;
                let receipt = execution.receipt();
                if !receipt.accounting_valid() {
                    return Err(StoreError::Corrupt {
                        context: "terminal purge receipt has invalid accounting",
                    });
                }
                return Ok(receipt);
            }
        }
    }

    /// Resumes every durable nonterminal destructive operation without its
    /// initiating client, grant, or original request process.
    pub async fn resume_pending_purges(&self, budget_per_shard: usize) -> Result<usize> {
        let mut resumed = 0usize;
        for shard in &self.shards {
            for execution in shard.pending_purges(budget_per_shard).await? {
                self.drive_purge(execution).await?;
                resumed = resumed.saturating_add(1);
            }
        }
        Ok(resumed)
    }

    /// Runs one bounded collection pass across every shard.
    pub async fn collect(&self, now: Timestamp, budget_per_shard: usize) -> Result<CollectReport> {
        self.resume_pending_purges(budget_per_shard).await?;
        // Target-shard disposition indexes do not carry a second copy of the
        // anchor's terminal bit. If the operation budget left any work, defer
        // every ordinary expiry pass so no target shard can reclaim a cursor-
        // lag disposition belonging to a still-frozen operation.
        for shard in &self.shards {
            if !shard.pending_purges(1).await?.is_empty() {
                return Ok(CollectReport {
                    more_work: true,
                    ..CollectReport::default()
                });
            }
        }
        let mut report = CollectReport::default();
        for shard in &self.shards {
            let mut partial = shard.collect(now, budget_per_shard).await?;
            for fence in core::mem::take(&mut partial.expired_child_fences) {
                if !self
                    .shard(fence.child)
                    .purge_targets(
                        fence.anchor,
                        vec![fence.child],
                        now,
                        Burial::Expired,
                        fence.absolute_max_expiry,
                    )
                    .await?
                {
                    return Err(StoreError::Engine(
                        "expired child reservation could not fence its target locator".into(),
                    ));
                }
                if !self
                    .shard(fence.anchor)
                    .account_purged_children(fence.anchor, vec![fence.child])
                    .await?
                {
                    return Err(StoreError::Engine(
                        "expired child reservation could not retire its inventory".into(),
                    ));
                }
                partial.child_permits_reclaimed = partial.child_permits_reclaimed.saturating_add(1);
            }
            report.merge(partial);
        }
        Ok(report)
    }

    /// Checks cross-table consistency across every shard.
    pub async fn check(&self, repair: bool) -> Result<ConsistencyReport> {
        let mut report = ConsistencyReport::default();
        for shard in &self.shards {
            report.merge(shard.check(repair).await?);
        }
        Ok(report)
    }

    /// Waits until every mutation queued before this call is durable.
    pub async fn flush(&self) -> Result<()> {
        for shard in &self.shards {
            shard.flush().await?;
        }
        Ok(())
    }

    /// Reads the counters.
    pub fn stats(&self) -> Stats {
        let counters = &self.counters;
        Stats {
            fetches: counters.fetches.load(Ordering::Relaxed),
            fetch_hits: counters.fetch_hits.load(Ordering::Relaxed),
            mutations: counters.mutations.load(Ordering::Relaxed),
            unavailable: counters.unavailable.load(Ordering::Relaxed),
            rejected: counters.rejected.load(Ordering::Relaxed),
            commits: counters.commits.load(Ordering::Relaxed),
            batched_jobs: counters.batched_jobs.load(Ordering::Relaxed),
            collected: counters.collected.load(Ordering::Relaxed),
        }
    }
}

fn shard_path(root: &Path, index: usize) -> PathBuf {
    root.join(format!("shard-{index:03}.redb"))
}
