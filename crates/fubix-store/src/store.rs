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
use crate::engine::{CollectReport, ConsistencyReport, InvitationClaim, PurgeExecution};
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
    /// Optional global live payload-byte cap across all shards.
    ///
    /// When set, new `Create` and `CAS` mutations fail with
    /// [`StoreError::StorageFull`] once reached while `Delete` and `collect()`
    /// remain operational.
    pub max_total_bytes: Option<u64>,
    /// Optional global live object-count cap across all shards.
    pub max_total_objects: Option<u64>,
    /// Optional minimum free filesystem bytes required to accept new writes.
    ///
    /// Prevents copy-on-write `redb` ENOSPC deadlocks by halting new intake
    /// while leaving free space headroom for deletions and collection.
    pub min_free_disk_bytes: Option<u64>,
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
            max_total_bytes: None,
            max_total_objects: None,
            min_free_disk_bytes: None,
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

/// Live storage utilization snapshot across all shards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreUsage {
    /// Number of configured shards.
    pub shard_count: usize,
    /// Approximate number of live objects across all shards.
    pub live_objects: u64,
    /// Approximate sum of live payload bytes across all shards.
    pub live_bytes: u64,
    /// Sum of on-disk `.redb` file sizes across all shards.
    pub disk_bytes: u64,
    /// Available bytes on the store's filesystem, if measurable on this platform.
    pub free_disk_bytes: Option<u64>,
}

/// Result of compacting all shards offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactReport {
    /// Number of shards compacted.
    pub shards: usize,
    /// Total on-disk `.redb` bytes before compaction.
    pub bytes_before: u64,
    /// Total on-disk `.redb` bytes after compaction.
    pub bytes_after: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoreManifest {
    schema_version: u32,
    shards: usize,
}

const MANIFEST_FILE: &str = "store-manifest.json";

/// A sharded, transactional, durable object store.
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    shards: Box<[Shard]>,
    mask: usize,
    counters: Arc<Counters>,
    startup_report: ConsistencyReport,
    max_total_bytes: Option<u64>,
    max_total_objects: Option<u64>,
    min_free_disk_bytes: Option<u64>,
}

impl Store {
    /// Opens (or creates) a store rooted at `config.path`.
    pub fn open(config: &StoreConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.path).map_err(|source| StoreError::Open {
            path: config.path.clone(),
            source,
        })?;
        verify_or_init_manifest(&config.path, config.shards)?;

        let counters = Arc::new(Counters::default());
        let shard_config = ShardConfig {
            queue_depth: config.queue_depth,
            max_batch: config.max_batch,
            durable: config.durable,
            cache_bytes: config.cache_bytes,
            repair_on_open: config.repair_on_open,
        };

        let mut shards = Vec::with_capacity(config.shards);
        let mut startup_report = ConsistencyReport::default();
        for index in 0..config.shards {
            let path = shard_path(&config.path, index);
            let (shard, report) = Shard::open(index, &path, shard_config, &counters)?;
            startup_report.merge(report);
            shards.push(shard);
        }

        let peers: Arc<[fubix_proto::VerifyingKey]> =
            shards.iter().map(|shard| shard.node.public_key()).collect();
        for shard in &shards {
            let database = shard.database();
            let txn = database.begin_write()?;
            shard.node.pin(&txn, Arc::clone(&peers))?;
            txn.commit()?;
        }

        let store = Self {
            root: config.path.clone(),
            shards: shards.into_boxed_slice(),
            mask: config.shards.saturating_sub(1),
            counters,
            startup_report,
            max_total_bytes: config.max_total_bytes,
            max_total_objects: config.max_total_objects,
            min_free_disk_bytes: config.min_free_disk_bytes,
        };
        Ok(store)
    }

    /// Ordered, durable node identities. Callers may pin these out of band;
    /// statements never introduce their own trusted verification key.
    pub fn node_verifying_keys(&self) -> Vec<fubix_proto::VerifyingKey> {
        self.shards
            .iter()
            .map(|shard| shard.node.public_key())
            .collect()
    }

    /// Consistency report captured during startup repair (if `repair_on_open` was enabled).
    pub const fn startup_report(&self) -> &ConsistencyReport {
        &self.startup_report
    }

    /// Whether every shard writer thread is alive and the filesystem is above
    /// the configured free-space waterline.
    pub fn is_healthy(&self) -> bool {
        if !self.shards.iter().all(Shard::is_writer_alive) {
            return false;
        }
        if let (Some(min_free), Some(free)) =
            (self.min_free_disk_bytes, free_disk_bytes(&self.root))
            && free < min_free
        {
            return false;
        }
        true
    }

    /// Returns a point-in-time snapshot of live and on-disk storage utilization.
    pub fn usage(&self) -> StoreUsage {
        let mut live_objects = 0u64;
        let mut live_bytes = 0u64;
        let mut disk_bytes = 0u64;
        for shard in &self.shards {
            live_objects = live_objects.saturating_add(shard.live_objects());
            live_bytes = live_bytes.saturating_add(shard.live_bytes());
            if let Ok(meta) = std::fs::metadata(shard.path()) {
                disk_bytes = disk_bytes.saturating_add(meta.len());
            }
        }
        StoreUsage {
            shard_count: self.shards.len(),
            live_objects,
            live_bytes,
            disk_bytes,
            free_disk_bytes: free_disk_bytes(&self.root),
        }
    }

    fn check_write_capacity(&self, incoming_bytes: u64, adds_object: bool) -> Result<()> {
        if let Some(max_objects) = self.max_total_objects {
            let live_objects: u64 = self.shards.iter().map(Shard::live_objects).sum();
            let projected = live_objects.saturating_add(u64::from(adds_object));
            if projected > max_objects {
                return Err(StoreError::StorageFull);
            }
        }
        if let Some(max_bytes) = self.max_total_bytes {
            let live_bytes: u64 = self.shards.iter().map(Shard::live_bytes).sum();
            if live_bytes.saturating_add(incoming_bytes) > max_bytes {
                return Err(StoreError::StorageFull);
            }
        }
        if let Some(min_free) = self.min_free_disk_bytes
            && let Some(free) = free_disk_bytes(&self.root)
            && free.saturating_sub(incoming_bytes) < min_free
        {
            return Err(StoreError::StorageFull);
        }
        Ok(())
    }

    /// Creates a consistent, flushed backup of the store manifest and all shard files.
    pub async fn backup(&self, destination: &Path) -> Result<()> {
        self.flush().await?;
        let root = self.root.clone();
        let shard_paths: Vec<PathBuf> = self
            .shards
            .iter()
            .map(|shard| shard.path().to_path_buf())
            .collect();
        let dest = destination.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<()> {
            std::fs::create_dir_all(&dest).map_err(|source| StoreError::Open {
                path: dest.clone(),
                source,
            })?;
            let manifest_src = root.join(MANIFEST_FILE);
            if manifest_src.exists() {
                std::fs::copy(&manifest_src, dest.join(MANIFEST_FILE)).map_err(|source| {
                    StoreError::Open {
                        path: dest.join(MANIFEST_FILE),
                        source,
                    }
                })?;
            }
            for src in shard_paths {
                let Some(name) = src.file_name() else {
                    continue;
                };
                let dst = dest.join(name);
                std::fs::copy(&src, &dst)
                    .map_err(|source| StoreError::Open { path: dst, source })?;
            }
            Ok(())
        })
        .await
        .map_err(|_| StoreError::WriterUnavailable)?
    }

    /// Compacts every shard database offline (must not be called while another
    /// `fubixd` process has the store open).
    pub fn compact_offline(config: &StoreConfig) -> Result<CompactReport> {
        config.validate()?;
        verify_or_init_manifest(&config.path, config.shards)?;
        let mut report = CompactReport {
            shards: config.shards,
            ..CompactReport::default()
        };
        for index in 0..config.shards {
            let path = shard_path(&config.path, index);
            if !path.exists() {
                continue;
            }
            let before = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            report.bytes_before = report.bytes_before.saturating_add(before);
            let mut db = redb::Database::builder()
                .set_cache_size(config.cache_bytes)
                .open(&path)?;
            while db.compact()? {}
            drop(db);
            let after = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            report.bytes_after = report.bytes_after.saturating_add(after);
        }
        Ok(report)
    }

    /// Restores a backed-up store directory into an empty target directory,
    /// validating manifest integrity and shard file completeness.
    pub fn restore_offline(backup_dir: &Path, destination: &Path) -> Result<usize> {
        let manifest_path = backup_dir.join(MANIFEST_FILE);
        let manifest_bytes = std::fs::read(&manifest_path).map_err(|source| StoreError::Open {
            path: manifest_path.clone(),
            source,
        })?;
        let manifest: StoreManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|_| StoreError::Config("backup store manifest is malformed"))?;
        if manifest.schema_version != 10
            || manifest.shards == 0
            || !manifest.shards.is_power_of_two()
            || manifest.shards > 1024
        {
            return Err(StoreError::Config(
                "backup store manifest has unsupported schema or shard count",
            ));
        }
        if destination.exists()
            && std::fs::read_dir(destination)
                .map_err(|source| StoreError::Open {
                    path: destination.to_path_buf(),
                    source,
                })?
                .next()
                .is_some()
        {
            return Err(StoreError::Config(
                "refusing to restore into a non-empty destination directory",
            ));
        }
        std::fs::create_dir_all(destination).map_err(|source| StoreError::Open {
            path: destination.to_path_buf(),
            source,
        })?;
        for index in 0..manifest.shards {
            let src = shard_path(backup_dir, index);
            if !src.is_file() {
                return Err(StoreError::Config(
                    "backup directory is missing a shard file",
                ));
            }
            let dst = shard_path(destination, index);
            std::fs::copy(&src, &dst).map_err(|source| StoreError::Open { path: dst, source })?;
        }
        std::fs::copy(&manifest_path, destination.join(MANIFEST_FILE)).map_err(|source| {
            StoreError::Open {
                path: destination.join(MANIFEST_FILE),
                source,
            }
        })?;
        Ok(manifest.shards)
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
        self.counters.fetches.fetch_add(1, Ordering::Relaxed);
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
        self.counters.fetch_hits.fetch_add(1, Ordering::Relaxed);
        Ok(Some(found))
    }

    async fn fetch_raw(&self, locator: Locator, now: Timestamp) -> Result<Option<FetchedObject>> {
        let database = self.shard(locator).database();
        tokio::task::spawn_blocking(move || {
            let txn = database.begin_read()?;
            let found = crate::engine::fetch(&txn, locator, now)?;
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
            let incoming = u64::try_from(command.payload.len()).unwrap_or(u64::MAX);
            self.check_write_capacity(incoming, true)?;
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
        let incoming = u64::try_from(command.payload.len()).unwrap_or(u64::MAX);
        self.check_write_capacity(incoming, false)?;
        self.shard(command.shard_key())
            .compare_and_swap(command)
            .await
    }

    /// Commits destructive authorization and its recovery record without
    /// driving target removal. `Accepted` means the complete intent (and a
    /// compaction's cutover) is durable; it is not a completion receipt.
    /// `resume_pending_purges` or exact `purge` replay finishes the operation.
    pub async fn begin_destructive(&self, command: PurgeCommand) -> Result<Outcome> {
        Ok(self
            .shard(command.shard_key())
            .authorize_purge(command)
            .await?
            .outcome)
    }

    /// Retrieves a verifiable completion statement after terminal evidence has
    /// been durably acknowledged by every participating shard. The caller pins
    /// `node_verifying_keys` separately; no signature establishes physical erasure.
    pub async fn signed_destructive_receipt(
        &self,
        anchor: Locator,
        operation_id: fubix_proto::ids::RequestNonce,
    ) -> Result<Option<fubix_proto::node::SignedDestructiveReceipt>> {
        let primary = self.shard(anchor);
        let Some(execution) = primary.purge_execution(anchor, operation_id).await? else {
            return Ok(None);
        };
        if !execution.terminal || execution.terminal_sync_next as usize != execution.targets.len() {
            return Ok(None);
        }
        let evidence = primary.terminal_proof(&execution).await?;
        Ok(Some(fubix_proto::node::SignedDestructiveReceipt {
            receipt: execution.receipt(),
            evidence,
        }))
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
            if let Some(execution) = authorization.execution {
                return Ok(Outcome::Terminal(self.drive_purge(execution).await?));
            }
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

    async fn drive_purge(&self, execution: PurgeExecution) -> Result<DestructiveReceipt> {
        loop {
            if let Some(receipt) = self.drive_purge_step(&execution, MAX_PURGE_TARGETS).await? {
                return Ok(receipt);
            }
        }
    }

    /// Executes at most one server-derived destructive-operation batch.
    ///
    /// The public request path calls this repeatedly to obtain a terminal
    /// receipt. The collector calls it once per discovered operation so its
    /// configured budget bounds target work as well as operation discovery.
    #[expect(
        clippy::too_many_lines,
        reason = "one batch keeps dispatch, durable progress, and race reconciliation visible"
    )]
    async fn drive_purge_step(
        &self,
        expected: &PurgeExecution,
        target_budget: usize,
    ) -> Result<Option<DestructiveReceipt>> {
        let primary_index = self.shard_index(expected.anchor);
        let primary = self
            .shards
            .get(primary_index)
            .ok_or(StoreError::Config("primary shard is unavailable"))?;
        let execution = primary
            .purge_execution(expected.anchor, expected.manifest.operation_id)
            .await?
            .ok_or(StoreError::Corrupt {
                context: "purge operation disappeared before execution",
            })?;
        if !execution.same_operation(expected) {
            return Err(StoreError::Corrupt {
                context: "purge operation identity changed before execution",
            });
        }
        if execution.terminal {
            let receipt = execution.receipt();
            if !receipt.accounting_valid() {
                return Err(StoreError::Corrupt {
                    context: "terminal purge receipt has invalid accounting",
                });
            }
            let start = execution.terminal_sync_next as usize;
            if start > execution.targets.len() {
                return Err(StoreError::Corrupt {
                    context: "terminal evidence cursor exceeds target inventory",
                });
            }
            let target_budget = target_budget.clamp(1, MAX_PURGE_TARGETS);
            let end = start
                .saturating_add(target_budget)
                .min(execution.targets.len());
            let mut target_shards = std::collections::BTreeSet::new();
            for target in &execution.targets[start..end] {
                target_shards.insert(self.shard_index(*target));
            }
            let proof = primary.terminal_proof(&execution).await?;
            let mut acknowledgments = Vec::new();
            for index in target_shards {
                acknowledgments.push(
                    self.shards
                        .get(index)
                        .ok_or(StoreError::Config("target shard is unavailable"))?
                        .mark_purge_terminal(execution.clone(), proof.clone())
                        .await?,
                );
            }
            let _ = primary
                .advance_terminal_sync(
                    execution.clone(),
                    end.saturating_sub(start),
                    &proof,
                    &acknowledgments,
                )
                .await?;
            let current = primary
                .purge_execution(execution.anchor, execution.manifest.operation_id)
                .await?
                .ok_or(StoreError::Corrupt {
                    context: "purge operation disappeared during terminal synchronization",
                })?;
            if !current.same_operation(&execution) {
                return Err(StoreError::Corrupt {
                    context: "purge operation identity changed during terminal synchronization",
                });
            }
            if current.terminal_sync_next as usize == current.targets.len() {
                return Ok(Some(current.receipt()));
            }
            if current.terminal_sync_next <= execution.terminal_sync_next {
                return Err(StoreError::Corrupt {
                    context: "terminal synchronization did not advance its durable cursor",
                });
            }
            return Ok(None);
        }

        let start = execution.next_index as usize;
        if start > execution.targets.len() {
            return Err(StoreError::Corrupt {
                context: "purge cursor exceeds target inventory",
            });
        }
        let target_budget = target_budget.clamp(1, MAX_PURGE_TARGETS);
        let end = start
            .saturating_add(target_budget)
            .min(execution.targets.len());
        let batch = execution.targets[start..end].to_vec();
        let mut grouped = std::collections::BTreeMap::<usize, Vec<Locator>>::new();
        for target in &batch {
            grouped
                .entry(self.shard_index(*target))
                .or_default()
                .push(*target);
        }
        let Some(authorized) = primary.authorize_batch(&execution, batch).await? else {
            // A concurrent driver advanced the same durable operation. Retry
            // from the committed cursor without signing stale progress.
            return Ok(None);
        };
        let mut proofs = Vec::with_capacity(grouped.len());
        for index in grouped.keys() {
            let shard = self
                .shards
                .get(*index)
                .ok_or(StoreError::Config("target shard is unavailable"))?;
            proofs.push(shard.purge_operation_targets(&authorized).await?);
        }
        let _ = primary.complete_purge_batch(authorized, &proofs).await?;

        // Always reload the committed source of truth. A racing driver may
        // have advanced more than this caller, but stable operation identity
        // must remain unchanged.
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
            // Terminalization and evidence fan-out are deliberately separate
            // durable steps. The next bounded iteration performs the fan-out.
            return Ok(None);
        }
        if current.next_index <= execution.next_index {
            return Err(StoreError::Corrupt {
                context: "purge batch completed without advancing its durable cursor",
            });
        }
        Ok(None)
    }

    async fn resume_pending_purges_pass(
        &self,
        budget_per_shard: usize,
    ) -> (usize, bool, Option<StoreError>) {
        if budget_per_shard == 0 {
            return (0, false, None);
        }

        let mut resumed = 0usize;
        let mut had_work = false;
        let mut deferred_error = None;
        for shard in &self.shards {
            let scan = match shard.pending_purges(budget_per_shard).await {
                Ok(scan) => scan,
                Err(error) => {
                    if deferred_error.is_none() {
                        deferred_error = Some(error);
                    }
                    continue;
                }
            };
            had_work |= scan.had_work;
            if scan.corrupt_records != 0 && deferred_error.is_none() {
                deferred_error = Some(StoreError::Corrupt {
                    context: "one or more pending purge operations are malformed",
                });
            }
            let mut remaining = budget_per_shard;
            for execution in scan.executions {
                if remaining == 0 {
                    break;
                }
                let pending_targets = execution
                    .targets
                    .len()
                    .saturating_sub(execution.next_index as usize);
                // A zero-target Delete still performs one durable terminalization
                // step, so charge at least one unit of the collector budget.
                let step_budget = pending_targets.min(remaining).clamp(1, MAX_PURGE_TARGETS);
                // Charge the attempted step even when a target shard is currently
                // unavailable. Otherwise one faulty operation could make a
                // nominally bounded pass attempt every later operation at full
                // cost as well.
                remaining = remaining.saturating_sub(step_budget);
                match self.drive_purge_step(&execution, step_budget).await {
                    Ok(_) => resumed = resumed.saturating_add(1),
                    Err(error) => {
                        if deferred_error.is_none() {
                            deferred_error = Some(error);
                        }
                    }
                }
            }
        }
        (resumed, had_work, deferred_error)
    }

    /// Resumes durable nonterminal destructive operations without their
    /// initiating client, grant, or original request process.
    ///
    /// Work and errors are isolated by anchor shard: a malformed or unavailable
    /// operation is surfaced after other shards have received their bounded
    /// progress opportunity.
    pub async fn resume_pending_purges(&self, budget_per_shard: usize) -> Result<usize> {
        let (resumed, _, error) = self.resume_pending_purges_pass(budget_per_shard).await;
        if let Some(error) = error {
            Err(error)
        } else {
            Ok(resumed)
        }
    }

    /// Runs one bounded collection pass across every shard, returning both the
    /// aggregate progress report and any deferred shard/operation fault so the
    /// background collector can keep draining healthy shards while logging errors.
    pub async fn collect_detailed(
        &self,
        now: Timestamp,
        budget_per_shard: usize,
    ) -> (CollectReport, Option<StoreError>) {
        let (resumed, had_destructive_work, mut deferred_error) =
            self.resume_pending_purges_pass(budget_per_shard).await;
        let mut report = CollectReport {
            destructive_progress: resumed > 0,
            more_work: had_destructive_work,
            ..CollectReport::default()
        };

        for shard in &self.shards {
            let mut partial = match shard.collect(now, budget_per_shard).await {
                Ok(partial) => partial,
                Err(error) => {
                    if deferred_error.is_none() {
                        deferred_error = Some(error);
                    }
                    continue;
                }
            };
            if partial.corrupt_purge_cleanup_entries != 0 && deferred_error.is_none() {
                // engine::collect deliberately commits unrelated cleanup before
                // reporting malformed per-operation metadata. Preserve that
                // isolation while still making the storage fault visible to the
                // collector/operator.
                deferred_error = Some(StoreError::Corrupt {
                    context: "one or more destructive cleanup records are malformed",
                });
            }

            // Promptly bury children of expired Heads across shards (batched
            // per target shard & anchor) instead of holding up to 256 MiB for 180d.
            let mut grouped_expired: std::collections::BTreeMap<
                (usize, Locator, Timestamp),
                Vec<Locator>,
            > = std::collections::BTreeMap::new();
            for fence in core::mem::take(&mut partial.expired_head_children) {
                let target_shard = self.shard_index(fence.child);
                grouped_expired
                    .entry((target_shard, fence.anchor, fence.absolute_max_expiry))
                    .or_default()
                    .push(fence.child);
            }
            for ((target_shard, anchor, abs_expiry), targets) in grouped_expired {
                if let Some(shard_ref) = self.shards.get(target_shard)
                    && let Err(error) = shard_ref
                        .purge_targets(anchor, targets, now, Burial::Expired, abs_expiry)
                        .await
                    && deferred_error.is_none()
                {
                    deferred_error = Some(error);
                }
            }

            for fence in core::mem::take(&mut partial.expired_child_fences) {
                let target_fenced = match self
                    .shard(fence.child)
                    .purge_targets(
                        fence.anchor,
                        vec![fence.child],
                        now,
                        Burial::Expired,
                        fence.absolute_max_expiry,
                    )
                    .await
                {
                    Ok(accounted) => accounted,
                    Err(error) => {
                        if deferred_error.is_none() {
                            deferred_error = Some(error);
                        }
                        continue;
                    }
                };
                if !target_fenced {
                    if deferred_error.is_none() {
                        deferred_error = Some(StoreError::Engine(
                            "expired child reservation could not fence its target locator".into(),
                        ));
                    }
                    continue;
                }

                match self
                    .shard(fence.anchor)
                    .account_purged_children(fence.anchor, vec![fence.child])
                    .await
                {
                    Ok(true) => {
                        partial.child_permits_reclaimed =
                            partial.child_permits_reclaimed.saturating_add(1);
                    }
                    Ok(false) => {
                        if deferred_error.is_none() {
                            deferred_error = Some(StoreError::Engine(
                                "expired child reservation could not retire its inventory".into(),
                            ));
                        }
                    }
                    Err(error) => {
                        if deferred_error.is_none() {
                            deferred_error = Some(error);
                        }
                    }
                }
            }
            report.merge(partial);
        }
        (report, deferred_error)
    }

    /// Runs one bounded collection pass across every shard.
    pub async fn collect(&self, now: Timestamp, budget_per_shard: usize) -> Result<CollectReport> {
        let (report, deferred_error) = self.collect_detailed(now, budget_per_shard).await;
        if let Some(error) = deferred_error {
            Err(error)
        } else {
            Ok(report)
        }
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

fn verify_or_init_manifest(root: &Path, expected_shards: usize) -> Result<()> {
    let manifest_path = root.join(MANIFEST_FILE);
    if manifest_path.exists() {
        let raw = std::fs::read(&manifest_path).map_err(|source| StoreError::Open {
            path: manifest_path.clone(),
            source,
        })?;
        let manifest: StoreManifest = serde_json::from_slice(&raw)
            .map_err(|_| StoreError::Config("store manifest is malformed"))?;
        if manifest.schema_version != 10 {
            return Err(StoreError::Config(
                "store manifest schema version is not supported",
            ));
        }
        if manifest.shards != expected_shards {
            return Err(StoreError::Config(
                "configured shard count does not match existing store manifest",
            ));
        }
        return Ok(());
    }

    // Detect existing pre-manifest v10 shard files and verify their count matches
    // before writing the manifest, preventing silent misrouting on resharding.
    let mut existing_indices = Vec::new();
    for entry in std::fs::read_dir(root).map_err(|source| StoreError::Open {
        path: root.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| StoreError::Open {
            path: root.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        if let Some(text) = name.to_str()
            && let Some(stem) = text
                .strip_prefix("shard-")
                .and_then(|s| s.strip_suffix(".redb"))
            && let Ok(index) = stem.parse::<usize>()
        {
            existing_indices.push(index);
        }
    }
    if !existing_indices.is_empty() {
        existing_indices.sort_unstable();
        let expected: Vec<usize> = (0..expected_shards).collect();
        if existing_indices != expected {
            return Err(StoreError::Config(
                "configured shard count does not match existing shard files on disk",
            ));
        }
    }

    let manifest = StoreManifest {
        schema_version: 10,
        shards: expected_shards,
    };
    let encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| StoreError::Config("failed to encode store manifest"))?;
    let tmp = root.join(".store-manifest.json.tmp");
    std::fs::write(&tmp, encoded).map_err(|source| StoreError::Open {
        path: tmp.clone(),
        source,
    })?;
    std::fs::rename(&tmp, &manifest_path).map_err(|source| StoreError::Open {
        path: manifest_path,
        source,
    })?;
    Ok(())
}

#[cfg(unix)]
fn free_disk_bytes(path: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(path).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

#[cfg(not(unix))]
fn free_disk_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::codec::Encode as _;
    use fubix_proto::crypto::Digest;
    use fubix_proto::ids::RequestNonce;
    use fubix_proto::wire::{Operation, PurgeManifest, purge_target_set_hash};
    use redb::ReadableTableMetadata as _;

    use crate::engine::{
        PURGE_BATCH, PURGE_BATCH_EXPIRY, PURGE_DISPOSITION, PURGE_TERMINAL_EVIDENCE,
    };

    fn purge_batch_key(anchor: Locator, operation_id: RequestNonce, batch_index: u32) -> [u8; 52] {
        let mut key = [0u8; 52];
        key[..32].copy_from_slice(anchor.as_bytes());
        key[32..48].copy_from_slice(operation_id.as_bytes());
        key[48..].copy_from_slice(&batch_index.to_be_bytes());
        key
    }

    fn purge_batch_expiry_key(expiry: Timestamp, batch_key: [u8; 52]) -> [u8; 60] {
        let mut key = [0u8; 60];
        key[..8].copy_from_slice(&expiry.as_secs().to_be_bytes());
        key[8..].copy_from_slice(&batch_key);
        key
    }

    fn purge_disposition_key(
        anchor: Locator,
        operation_id: RequestNonce,
        target: Locator,
    ) -> [u8; 80] {
        let mut key = [0u8; 80];
        key[..32].copy_from_slice(anchor.as_bytes());
        key[32..48].copy_from_slice(operation_id.as_bytes());
        key[48..].copy_from_slice(target.as_bytes());
        key
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression fixture exposes both the committed cleanup and retained poison row"
    )]
    async fn collect_commits_terminal_cleanup_before_reporting_a_poisoned_row() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = StoreConfig::new(directory.path());
        config.shards = 2;
        config.durable = true;
        config.repair_on_open = false;
        let store = Store::open(&config).unwrap();
        let database = store.shards[0].database();

        let expiry = Timestamp::from_secs(100);
        let poison_anchor = Locator::from_bytes([0x10; 32]);
        let poison_id = RequestNonce::from_bytes([0x11; 16]);
        let terminal_anchor = Locator::from_bytes([0x20; 32]);
        let terminal_id = RequestNonce::from_bytes([0x21; 16]);
        let terminal_target = Locator::from_bytes([0x22; 32]);
        let target_set_hash = purge_target_set_hash(&[terminal_target]);
        let receipt = DestructiveReceipt {
            operation: Operation::Purge,
            locator: terminal_anchor,
            expected_generation: 7,
            expected_manifest: Digest::from_bytes([0x23; 32]),
            manifest: PurgeManifest {
                operation_id: terminal_id,
                target_set_hash,
                total_targets: 1,
                batch_count: 1,
            },
            request_commitment: Digest::from_bytes([0x24; 32]),
            absolute_max_expiry: expiry,
            target_count: 1,
            removed_count: 1,
            missing_count: 0,
            terminal_manifest: target_set_hash,
        };
        assert!(receipt.accounting_valid());
        let proof = store.shards[0]
            .node
            .sign(
                fubix_proto::node::EvidenceKind::Terminal,
                crate::node::terminal_binding(&receipt),
                crate::engine::PurgeTargetReport::default(),
            )
            .unwrap();

        let poison_key = purge_batch_key(poison_anchor, poison_id, 0);
        let terminal_key = purge_batch_key(terminal_anchor, terminal_id, 0);
        let poison_expiry_key = purge_batch_expiry_key(expiry, poison_key);
        let terminal_expiry_key = purge_batch_expiry_key(expiry, terminal_key);
        assert!(poison_expiry_key < terminal_expiry_key);

        let txn = database.begin_write().unwrap();
        txn.open_table(PURGE_BATCH)
            .unwrap()
            .insert(&poison_key, &[0xff_u8][..])
            .unwrap();
        for key in [poison_expiry_key, terminal_expiry_key] {
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .insert(&key, ())
                .unwrap();
        }
        txn.open_table(PURGE_TERMINAL_EVIDENCE)
            .unwrap()
            .insert(&terminal_key, receipt.to_canonical().as_slice())
            .unwrap();
        crate::node::store_terminal(&txn, &terminal_key, &proof).unwrap();
        txn.open_table(PURGE_DISPOSITION)
            .unwrap()
            .insert(
                &purge_disposition_key(terminal_anchor, terminal_id, terminal_target),
                1,
            )
            .unwrap();
        txn.commit().unwrap();

        // A deferred fault in shard zero must also allow the next shard to commit.
        let later_database = store.shards[1].database();
        let txn = later_database.begin_write().unwrap();
        txn.open_table(PURGE_BATCH_EXPIRY)
            .unwrap()
            .insert(&terminal_expiry_key, ())
            .unwrap();
        txn.open_table(PURGE_TERMINAL_EVIDENCE)
            .unwrap()
            .insert(&terminal_key, receipt.to_canonical().as_slice())
            .unwrap();
        crate::node::store_terminal(&txn, &terminal_key, &proof).unwrap();
        txn.open_table(PURGE_DISPOSITION)
            .unwrap()
            .insert(
                &purge_disposition_key(terminal_anchor, terminal_id, terminal_target),
                1,
            )
            .unwrap();
        txn.commit().unwrap();

        assert!(matches!(
            store.collect(Timestamp::from_secs(101), 16).await,
            Err(StoreError::Corrupt {
                context: "one or more destructive cleanup records are malformed"
            })
        ));

        let txn = database.begin_read().unwrap();
        assert!(
            txn.open_table(PURGE_BATCH)
                .unwrap()
                .get(&poison_key)
                .unwrap()
                .is_some()
        );
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .get(&poison_expiry_key)
                .unwrap()
                .is_some()
        );
        assert!(
            txn.open_table(PURGE_TERMINAL_EVIDENCE)
                .unwrap()
                .get(&terminal_key)
                .unwrap()
                .is_none()
        );
        assert!(
            txn.open_table(PURGE_BATCH_EXPIRY)
                .unwrap()
                .get(&terminal_expiry_key)
                .unwrap()
                .is_none()
        );
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 0);
        let txn = later_database.begin_read().unwrap();
        assert_eq!(
            txn.open_table(PURGE_BATCH_EXPIRY).unwrap().len().unwrap(),
            0
        );
        assert_eq!(
            txn.open_table(PURGE_TERMINAL_EVIDENCE)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(txn.open_table(PURGE_DISPOSITION).unwrap().len().unwrap(), 0);
    }
}
