//! One storage shard: a database, a writer thread, and a batching commit loop.
//!
//! # Why a writer thread and not a lock
//!
//! redb permits one writer and many concurrent readers. The naive way to expose
//! that from async code is a mutex around `begin_write`, which serialises every
//! mutation *and* parks an async task on a blocking lock. §6.2.25 records the
//! shape of that failure in the reviewed prototype: one process-wide mutex around
//! reads, writes, deletes, and collection, so unrelated Drops queued behind each
//! other and collection latency became API latency.
//!
//! Instead, each shard owns a dedicated OS thread that drains its queue and
//! applies **a batch of mutations inside one transaction, with one fsync**. This
//! is strictly better than a lock on three axes:
//!
//! * *Throughput.* The durable commit is the expensive part, and its cost is
//!   amortised across everything that arrived while the previous commit was in
//!   flight. Under load the batch grows on its own, so the system gets more
//!   efficient exactly when it needs to.
//! * *Latency isolation.* Collection is a queued job like any other, bounded by a
//!   budget, so it cannot monopolise the writer.
//! * *Async hygiene.* No async task ever blocks on a lock or on disk; it awaits a
//!   oneshot channel.
//!
//! Sharding by locator prefix multiplies all of this by the shard count, and
//! because locators are uniformly random the distribution needs no tuning.
//!
//! # Durability
//!
//! Replies are sent **after** the transaction commits, never before. A client
//! that receives `Accepted` has a durable write, which is what makes the client's
//! transaction journal (and therefore its crash recovery) sound.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::node::{self, AuthorizedBatch, NodeSigner};
use fubix_proto::node::{EvidenceKind, NodeEvidence};
use fubix_proto::time::Timestamp;
use redb::{Database, Durability, ReadableDatabase as _, ReadableTableMetadata as _};
use tokio::sync::{mpsc, oneshot};

use crate::command::{CasCommand, CreateCommand, PurgeCommand};
use crate::engine::{
    self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
    PendingPurgeScan, PurgeExecution, PurgeTargetReport,
};
use crate::error::{Result, StoreError};
use crate::record::{Burial, Outcome};

/// Counters exposed for operational visibility.
///
/// §16.4 forbids dynamic labels containing locators in metrics or traces, so
/// every counter here is a plain scalar. There is deliberately no per-object,
/// per-Drop, or per-client dimension: a metric with a locator in it is a metric
/// that reconstructs an access log.
#[derive(Debug, Default)]
pub struct Counters {
    // Committed objects/bytes plus positive deltas reserved by in-flight shard commits.
    reserved_usage: std::sync::Mutex<(u64, u64)>,
    /// Fetches served.
    pub fetches: AtomicU64,
    /// Fetches that found a live object.
    pub fetch_hits: AtomicU64,
    /// Mutations applied.
    pub mutations: AtomicU64,
    /// Mutations that produced [`Outcome::Unavailable`].
    pub unavailable: AtomicU64,
    /// Mutations rejected with a specific code.
    pub rejected: AtomicU64,
    /// Write transactions committed.
    pub commits: AtomicU64,
    /// Jobs applied across all commits, for computing mean batch size.
    pub batched_jobs: AtomicU64,
    /// Objects reclaimed by the collector.
    pub collected: AtomicU64,
}

#[derive(Default)]
struct BatchMetrics {
    mutations: u64,
    unavailable: u64,
    rejected: u64,
    collected: u64,
    usage_dirty: bool,
}

impl BatchMetrics {
    fn record(&mut self, outcome: &Outcome) {
        self.mutations = self.mutations.saturating_add(1);
        match outcome {
            Outcome::Accepted { .. } | Outcome::Terminal(_) => {
                self.usage_dirty = true;
            }
            Outcome::Unavailable => {
                self.unavailable = self.unavailable.saturating_add(1);
            }
            Outcome::Rejected(_) => {
                self.rejected = self.rejected.saturating_add(1);
            }
        }
    }

    fn commit_to(&self, counters: &Counters) {
        Counters::add(&counters.mutations, self.mutations);
        Counters::add(&counters.unavailable, self.unavailable);
        Counters::add(&counters.rejected, self.rejected);
        Counters::add(&counters.collected, self.collected);
    }
}

impl Counters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn add(counter: &AtomicU64, value: u64) {
        counter.fetch_add(value, Ordering::Relaxed);
    }
}

/// A unit of work for a shard's writer.
enum Job {
    Create(Box<CreateCommand>, oneshot::Sender<Result<Outcome>>),
    AuthorizeChild(
        Box<CreateCommand>,
        oneshot::Sender<Result<Option<ChildPermit>>>,
    ),
    CreateAuthorizedChild(
        Box<CreateCommand>,
        Box<ChildPermit>,
        oneshot::Sender<Result<Outcome>>,
    ),
    ConfirmChild {
        anchor: fubix_proto::ids::Locator,
        child: fubix_proto::ids::Locator,
        body: fubix_proto::crypto::Digest,
        now: Timestamp,
        reply: oneshot::Sender<Result<bool>>,
    },
    ClaimInvitation {
        invitation: fubix_proto::ids::InvitationId,
        claim: InvitationClaim,
        reply: oneshot::Sender<Result<bool>>,
    },
    CancelChildAuthorization {
        permit: Box<ChildPermit>,
        reply: oneshot::Sender<Result<bool>>,
    },
    Cas(Box<CasCommand>, oneshot::Sender<Result<Outcome>>),
    AuthorizePurge(Box<PurgeCommand>, oneshot::Sender<Result<AuthorizedPurge>>),
    PurgeTargets {
        anchor: fubix_proto::ids::Locator,
        targets: Vec<fubix_proto::ids::Locator>,
        now: Timestamp,
        cause: Burial,
        absolute_max_expiry: Timestamp,
        reply: oneshot::Sender<Result<bool>>,
    },
    PurgeOperationTargets {
        anchor: fubix_proto::ids::Locator,
        operation_id: fubix_proto::ids::RequestNonce,
        targets: Vec<fubix_proto::ids::Locator>,
        now: Timestamp,
        cause: Burial,
        absolute_max_expiry: Timestamp,
        reply: oneshot::Sender<Result<PurgeTargetReport>>,
    },
    AccountPurgedChildren {
        anchor: fubix_proto::ids::Locator,
        targets: Vec<fubix_proto::ids::Locator>,
        reply: oneshot::Sender<Result<bool>>,
    },
    CompletePurgeBatch {
        execution: PurgeExecution,
        targets: Vec<fubix_proto::ids::Locator>,
        removed_count: u32,
        missing_count: u32,
        reply: oneshot::Sender<Result<bool>>,
    },
    MarkPurgeTerminal {
        execution: PurgeExecution,
        proof: NodeEvidence,
        reply: oneshot::Sender<Result<bool>>,
    },
    AdvanceTerminalSync {
        execution: PurgeExecution,
        synchronized_count: usize,
        reply: oneshot::Sender<Result<bool>>,
    },
    Collect {
        now: Timestamp,
        budget: usize,
        reply: oneshot::Sender<Result<CollectReport>>,
    },
    PendingPurges {
        budget: usize,
        reply: oneshot::Sender<Result<PendingPurgeScan>>,
    },
    PurgeExecution {
        anchor: fubix_proto::ids::Locator,
        operation_id: fubix_proto::ids::RequestNonce,
        reply: oneshot::Sender<Result<Option<PurgeExecution>>>,
    },
    Check {
        repair: bool,
        reply: oneshot::Sender<Result<ConsistencyReport>>,
    },
    Flush(oneshot::Sender<()>),
}

/// A reply that has been computed but not yet released to its caller.
enum Pending {
    Outcome(oneshot::Sender<Result<Outcome>>, Outcome),
    Permit(
        oneshot::Sender<Result<Option<ChildPermit>>>,
        Option<Box<ChildPermit>>,
    ),
    AuthorizedPurge(
        oneshot::Sender<Result<AuthorizedPurge>>,
        Box<AuthorizedPurge>,
    ),
    Collect(oneshot::Sender<Result<CollectReport>>, CollectReport),
    Check(
        oneshot::Sender<Result<ConsistencyReport>>,
        ConsistencyReport,
    ),
    Bool(oneshot::Sender<Result<bool>>, bool),
    PurgeTargetReport(
        oneshot::Sender<Result<PurgeTargetReport>>,
        PurgeTargetReport,
    ),
    PurgeExecutions(oneshot::Sender<Result<PendingPurgeScan>>, PendingPurgeScan),
    PurgeExecution(
        oneshot::Sender<Result<Option<PurgeExecution>>>,
        Option<PurgeExecution>,
    ),
    Flush(oneshot::Sender<()>),
}

impl Pending {
    /// Releases the reply after a successful commit.
    fn release(self) {
        match self {
            Self::Outcome(reply, outcome) => drop(reply.send(Ok(outcome))),
            Self::Permit(reply, permit) => drop(reply.send(Ok(permit.map(|permit| *permit)))),
            Self::AuthorizedPurge(reply, authorization) => {
                drop(reply.send(Ok(*authorization)));
            }
            Self::Collect(reply, report) => drop(reply.send(Ok(report))),
            Self::Check(reply, report) => drop(reply.send(Ok(report))),
            Self::Bool(reply, value) => drop(reply.send(Ok(value))),
            Self::PurgeTargetReport(reply, report) => drop(reply.send(Ok(report))),
            Self::PurgeExecutions(reply, executions) => drop(reply.send(Ok(executions))),
            Self::PurgeExecution(reply, execution) => drop(reply.send(Ok(execution))),
            Self::Flush(reply) => drop(reply.send(())),
        }
    }

    /// Fails the reply when the batch could not be committed.
    fn fail(self, error: &StoreError) {
        match self {
            Self::Outcome(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::Permit(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::AuthorizedPurge(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::Collect(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::Check(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::Bool(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::PurgeTargetReport(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::PurgeExecutions(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::PurgeExecution(reply, _) => drop(reply.send(Err(error.clone_for_batch()))),
            Self::Flush(reply) => drop(reply.send(())),
        }
    }
}

/// One shard of the store.
#[derive(Debug)]
pub(crate) struct Shard {
    pub(crate) node: NodeSigner,
    path: PathBuf,
    database: Arc<Database>,
    writer: mpsc::Sender<Job>,
    live_objects: Arc<AtomicU64>,
    live_bytes: Arc<AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// How a shard's writer is configured.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShardConfig {
    pub(crate) max_objects: Option<u64>,
    pub(crate) max_bytes: Option<u64>,
    pub(crate) queue_depth: usize,
    pub(crate) max_batch: usize,
    pub(crate) durable: bool,
    pub(crate) cache_bytes: usize,
    pub(crate) repair_on_open: bool,
}

impl Shard {
    /// Opens a shard, starting its writer thread.
    pub(crate) fn open(
        index: usize,
        path: &Path,
        config: ShardConfig,
        counters: &Arc<Counters>,
    ) -> Result<(Self, ConsistencyReport)> {
        let mut builder = Database::builder();
        builder.set_cache_size(config.cache_bytes);
        let database = Arc::new(builder.create(path)?);
        // The database now contains this shard's signing seed. Restrict access
        // before the first seed is written, including during an in-place upgrade.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |source| StoreError::Open {
                    path: path.to_path_buf(),
                    source,
                },
            )?;
        }

        let mut startup_report = ConsistencyReport::default();

        let node = {
            let txn = database.begin_write()?;
            engine::initialize(&txn)?;
            let node = NodeSigner::open(&txn, index)?;
            if config.repair_on_open {
                let first = engine::check(&txn, true)?;
                if !first.is_consistent() {
                    // Only re-scan when repair actually encountered anomalies
                    // so clean startups execute a single pass instead of three.
                    if !engine::check(&txn, false)?.is_consistent() {
                        return Err(StoreError::Corrupt {
                            context: "startup repair left an unsafe cross-table inconsistency",
                        });
                    }
                }
                startup_report = first;
            }
            txn.commit()?;
            node
        };

        let (initial_objects, initial_bytes) = {
            let read_txn = database.begin_read()?;
            engine::live_usage(&read_txn)?
        };
        let txn = database.begin_write()?;
        engine::set_live_bytes(&txn, initial_bytes)?;
        txn.commit()?;
        {
            let mut usage = counters
                .reserved_usage
                .lock()
                .map_err(|_| StoreError::WriterUnavailable)?;
            usage.0 += initial_objects;
            usage.1 += initial_bytes;
        }
        let live_objects = Arc::new(AtomicU64::new(initial_objects));
        let live_bytes = Arc::new(AtomicU64::new(initial_bytes));

        let (writer, receiver) = mpsc::channel(config.queue_depth.max(1));
        let thread_database = Arc::clone(&database);
        let thread_counters = Arc::clone(counters);
        let thread_objects = Arc::clone(&live_objects);
        let thread_bytes = Arc::clone(&live_bytes);
        let thread = std::thread::Builder::new()
            .name(format!("fubix-store-{index}"))
            .spawn(move || {
                run_writer(
                    &thread_database,
                    receiver,
                    config,
                    &thread_counters,
                    &thread_objects,
                    &thread_bytes,
                );
            })
            .map_err(|source| StoreError::Open {
                path: path.to_path_buf(),
                source,
            })?;

        Ok((
            Self {
                node,
                path: path.to_path_buf(),
                database,
                writer,
                live_objects,
                live_bytes,
                thread: Some(thread),
            },
            startup_report,
        ))
    }

    /// On-disk path of this shard's database file.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the dedicated shard writer thread is still accepting jobs.
    pub(crate) fn is_writer_alive(&self) -> bool {
        !self.writer.is_closed()
    }

    /// Approximate live object count in this shard.
    pub(crate) fn live_objects(&self) -> u64 {
        self.live_objects.load(Ordering::Relaxed)
    }

    /// Approximate live payload bytes in this shard.
    pub(crate) fn live_bytes(&self) -> u64 {
        self.live_bytes.load(Ordering::Relaxed)
    }

    /// A clone of the database handle, for read work on a blocking thread.
    pub(crate) fn database(&self) -> Arc<Database> {
        Arc::clone(&self.database)
    }

    async fn submit<T>(&self, make: impl FnOnce(oneshot::Sender<Result<T>>) -> Job) -> Result<T> {
        let (reply, wait) = oneshot::channel();
        self.writer
            .send(make(reply))
            .await
            .map_err(|_| StoreError::WriterUnavailable)?;
        wait.await.map_err(|_| StoreError::WriterUnavailable)?
    }

    pub(crate) async fn create(&self, command: CreateCommand) -> Result<Outcome> {
        self.submit(|reply| Job::Create(Box::new(command), reply))
            .await
    }

    pub(crate) async fn authorize_child(
        &self,
        command: CreateCommand,
    ) -> Result<Option<ChildPermit>> {
        self.submit(|reply| Job::AuthorizeChild(Box::new(command), reply))
            .await
    }

    pub(crate) async fn create_authorized_child(
        &self,
        command: CreateCommand,
        permit: ChildPermit,
    ) -> Result<Outcome> {
        self.submit(|reply| Job::CreateAuthorizedChild(Box::new(command), Box::new(permit), reply))
            .await
    }

    pub(crate) async fn confirm_child(
        &self,
        anchor: fubix_proto::ids::Locator,
        child: fubix_proto::ids::Locator,
        body: fubix_proto::crypto::Digest,
        now: Timestamp,
    ) -> Result<bool> {
        self.submit(|reply| Job::ConfirmChild {
            anchor,
            child,
            body,
            now,
            reply,
        })
        .await
    }

    pub(crate) async fn claim_invitation(
        &self,
        invitation: fubix_proto::ids::InvitationId,
        claim: InvitationClaim,
    ) -> Result<bool> {
        self.submit(|reply| Job::ClaimInvitation {
            invitation,
            claim,
            reply,
        })
        .await
    }

    pub(crate) async fn cancel_child_authorization(&self, permit: ChildPermit) -> Result<bool> {
        self.submit(|reply| Job::CancelChildAuthorization {
            permit: Box::new(permit),
            reply,
        })
        .await
    }

    pub(crate) async fn compare_and_swap(&self, command: CasCommand) -> Result<Outcome> {
        self.submit(|reply| Job::Cas(Box::new(command), reply))
            .await
    }

    pub(crate) async fn authorize_purge(&self, command: PurgeCommand) -> Result<AuthorizedPurge> {
        self.submit(|reply| Job::AuthorizePurge(Box::new(command), reply))
            .await
    }

    pub(crate) async fn purge_targets(
        &self,
        anchor: fubix_proto::ids::Locator,
        targets: Vec<fubix_proto::ids::Locator>,
        now: Timestamp,
        cause: Burial,
        absolute_max_expiry: Timestamp,
    ) -> Result<bool> {
        self.submit(|reply| Job::PurgeTargets {
            anchor,
            targets,
            now,
            cause,
            absolute_max_expiry,
            reply,
        })
        .await
    }

    pub(crate) async fn authorize_batch(
        &self,
        expected: &PurgeExecution,
        targets: Vec<fubix_proto::ids::Locator>,
    ) -> Result<Option<AuthorizedBatch>> {
        let execution = self
            .purge_execution(expected.anchor, expected.manifest.operation_id)
            .await?
            .ok_or(StoreError::Corrupt {
                context: "batch source disappeared before signing",
            })?;
        if !execution.same_operation(expected) {
            return Err(StoreError::Corrupt {
                context: "batch identity changed before signing",
            });
        }
        if execution != *expected {
            return Ok(None);
        }
        if self.node.owner(execution.anchor)? != self.node.index {
            return Err(StoreError::Config("wrong signing anchor"));
        }
        let proof = self.node.sign(
            EvidenceKind::Authorization,
            node::authorization_binding(&execution, &targets),
            PurgeTargetReport::default(),
        )?;
        let authorized = AuthorizedBatch {
            execution,
            targets,
            proof,
        };
        authorized.verify(&self.node)?;
        Ok(Some(authorized))
    }

    pub(crate) async fn purge_operation_targets(
        &self,
        authorized: &AuthorizedBatch,
    ) -> Result<NodeEvidence> {
        authorized.verify(&self.node)?;
        let targets = authorized.partition(self.node.index, self.node.peers()?.len());
        if targets.is_empty() {
            return Err(StoreError::Config("empty node target partition"));
        }
        let binding = authorized.result_binding(&targets);
        let execution = &authorized.execution;
        let cause = if execution.operation == fubix_proto::wire::Operation::Delete {
            Burial::Deleted
        } else {
            Burial::Purged
        };
        let report = self
            .submit(|reply| Job::PurgeOperationTargets {
                anchor: execution.anchor,
                operation_id: execution.manifest.operation_id,
                targets,
                now: execution.authorized_at,
                cause,
                absolute_max_expiry: execution.absolute_max_expiry,
                reply,
            })
            .await?;
        // submit resolves only after the target's transaction commits.
        self.node.sign(EvidenceKind::Disposition, binding, report)
    }

    pub(crate) async fn account_purged_children(
        &self,
        anchor: fubix_proto::ids::Locator,
        targets: Vec<fubix_proto::ids::Locator>,
    ) -> Result<bool> {
        self.submit(|reply| Job::AccountPurgedChildren {
            anchor,
            targets,
            reply,
        })
        .await
    }

    pub(crate) async fn complete_purge_batch(
        &self,
        authorized: AuthorizedBatch,
        proofs: &[NodeEvidence],
    ) -> Result<bool> {
        let report = authorized.verify_results(&self.node, proofs)?;
        self.submit(|reply| Job::CompletePurgeBatch {
            execution: authorized.execution,
            targets: authorized.targets,
            removed_count: report.removed_count,
            missing_count: report.missing_count,
            reply,
        })
        .await
    }

    pub(crate) async fn terminal_proof(&self, expected: &PurgeExecution) -> Result<NodeEvidence> {
        let current = self
            .purge_execution(expected.anchor, expected.manifest.operation_id)
            .await?
            .ok_or(StoreError::Corrupt {
                context: "terminal source disappeared before signing",
            })?;
        if !current.same_operation(expected)
            || !current.terminal
            || current.receipt() != expected.receipt()
            || !current.receipt().accounting_valid()
            || self.node.owner(current.anchor)? != self.node.index
        {
            return Err(StoreError::Corrupt {
                context: "terminal source changed before signing",
            });
        }
        self.node.sign(
            EvidenceKind::Terminal,
            node::terminal_binding(&current.receipt()),
            PurgeTargetReport::default(),
        )
    }

    pub(crate) async fn mark_purge_terminal(
        &self,
        execution: PurgeExecution,
        proof: NodeEvidence,
    ) -> Result<NodeEvidence> {
        self.node.verify(
            &proof,
            self.node.owner(execution.anchor)?,
            EvidenceKind::Terminal,
            node::terminal_binding(&execution.receipt()),
        )?;
        let binding = node::ack_binding(&proof);
        if !self
            .submit(|reply| Job::MarkPurgeTerminal {
                execution,
                proof,
                reply,
            })
            .await?
        {
            return Err(StoreError::Corrupt {
                context: "terminal evidence was not committed",
            });
        }
        self.node.sign(
            EvidenceKind::TerminalAck,
            binding,
            PurgeTargetReport::default(),
        )
    }

    pub(crate) async fn advance_terminal_sync(
        &self,
        execution: PurgeExecution,
        synchronized_count: usize,
        proof: &NodeEvidence,
        acknowledgments: &[NodeEvidence],
    ) -> Result<bool> {
        self.node.verify(
            proof,
            self.node.index,
            EvidenceKind::Terminal,
            node::terminal_binding(&execution.receipt()),
        )?;
        if self.node.owner(execution.anchor)? != self.node.index {
            return Err(StoreError::Config("wrong terminal anchor"));
        }
        let start = execution.terminal_sync_next as usize;
        let targets = execution
            .targets
            .get(start..start.saturating_add(synchronized_count))
            .ok_or(StoreError::Corrupt {
                context: "terminal acknowledgment range",
            })?;
        let expected: std::collections::BTreeSet<_> = targets
            .iter()
            .map(|target| self.node.owner(*target))
            .collect::<Result<_>>()?;
        let mut seen = std::collections::BTreeSet::new();
        for acknowledgment in acknowledgments {
            let index = usize::from(acknowledgment.signer);
            if !seen.insert(index) {
                return Err(StoreError::Corrupt {
                    context: "duplicate node acknowledgment",
                });
            }
            self.node.verify(
                acknowledgment,
                index,
                EvidenceKind::TerminalAck,
                node::ack_binding(proof),
            )?;
        }
        if expected != seen {
            return Err(StoreError::Corrupt {
                context: "incomplete node acknowledgments",
            });
        }
        self.submit(|reply| Job::AdvanceTerminalSync {
            execution,
            synchronized_count,
            reply,
        })
        .await
    }

    pub(crate) async fn collect(&self, now: Timestamp, budget: usize) -> Result<CollectReport> {
        let database = self.database();
        let has_work = tokio::task::spawn_blocking(move || -> Result<bool> {
            let txn = database.begin_read()?;
            engine::has_due_work(&txn, now)
        })
        .await
        .map_err(|_| StoreError::WriterUnavailable)??;
        if !has_work {
            return Ok(CollectReport::default());
        }
        self.submit(|reply| Job::Collect { now, budget, reply })
            .await
    }

    pub(crate) async fn pending_purges(&self, budget: usize) -> Result<PendingPurgeScan> {
        let database = self.database();
        let has_work = tokio::task::spawn_blocking(move || -> Result<bool> {
            let txn = database.begin_read()?;
            engine::has_pending_purges(&txn)
        })
        .await
        .map_err(|_| StoreError::WriterUnavailable)??;
        if !has_work {
            return Ok(PendingPurgeScan::default());
        }
        self.submit(|reply| Job::PendingPurges { budget, reply })
            .await
    }

    pub(crate) async fn purge_execution(
        &self,
        anchor: fubix_proto::ids::Locator,
        operation_id: fubix_proto::ids::RequestNonce,
    ) -> Result<Option<PurgeExecution>> {
        self.submit(|reply| Job::PurgeExecution {
            anchor,
            operation_id,
            reply,
        })
        .await
    }

    pub(crate) async fn check(&self, repair: bool) -> Result<ConsistencyReport> {
        self.submit(|reply| Job::Check { repair, reply }).await
    }

    /// Waits until every mutation queued before this call has been committed.
    pub(crate) async fn flush(&self) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.writer
            .send(Job::Flush(reply))
            .await
            .map_err(|_| StoreError::WriterUnavailable)?;
        wait.await.map_err(|_| StoreError::WriterUnavailable)
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        // Dropping the sender closes the queue; the writer drains what it has and
        // exits, and joining here guarantees the final commit has landed before
        // the database handle is released.
        if let Some(thread) = self.thread.take() {
            let (writer, _) = mpsc::channel(1);
            drop(core::mem::replace(&mut self.writer, writer));
            drop(thread.join());
        }
    }
}

/// The writer loop: drain, apply as one transaction, commit once, then reply.
fn run_writer(
    database: &Database,
    mut queue: mpsc::Receiver<Job>,
    config: ShardConfig,
    counters: &Counters,
    live_objects: &AtomicU64,
    live_bytes: &AtomicU64,
) {
    while let Some(first) = queue.blocking_recv() {
        let mut batch = Vec::with_capacity(config.max_batch);
        batch.push(first);
        // Isolate capacity refusals from cleanup and other independent requests.
        while config.max_objects.is_none()
            && config.max_bytes.is_none()
            && batch.len() < config.max_batch
        {
            match queue.try_recv() {
                Ok(job) => batch.push(job),
                Err(_) => break,
            }
        }

        let batched = batch.len() as u64;
        match apply_batch(database, batch, config, counters, live_objects, live_bytes) {
            Ok(()) => {
                Counters::bump(&counters.commits);
                Counters::add(&counters.batched_jobs, batched);
            }
            Err(StoreError::StorageFull) => (),
            Err(error) => {
                // A commit failure is a storage fault, not a client error. The
                // batch is reported failed in full; nothing partial is released.
                tracing::error!(error = %error, "shard write batch failed");
            }
        }
    }
}

fn job_to_failed_pending(job: Job) -> Pending {
    match job {
        Job::Create(_, reply) | Job::CreateAuthorizedChild(_, _, reply) | Job::Cas(_, reply) => {
            Pending::Outcome(reply, Outcome::Unavailable)
        }
        Job::AuthorizePurge(_, reply) => Pending::AuthorizedPurge(
            reply,
            Box::new(AuthorizedPurge {
                outcome: Outcome::Unavailable,
                execution: None,
            }),
        ),
        Job::AuthorizeChild(_, reply) => Pending::Permit(reply, None),
        Job::PurgeTargets { reply, .. }
        | Job::AccountPurgedChildren { reply, .. }
        | Job::ConfirmChild { reply, .. }
        | Job::ClaimInvitation { reply, .. }
        | Job::CancelChildAuthorization { reply, .. }
        | Job::CompletePurgeBatch { reply, .. }
        | Job::MarkPurgeTerminal { reply, .. }
        | Job::AdvanceTerminalSync { reply, .. } => Pending::Bool(reply, false),
        Job::PurgeOperationTargets { reply, .. } => {
            Pending::PurgeTargetReport(reply, PurgeTargetReport::default())
        }
        Job::PendingPurges { reply, .. } => {
            Pending::PurgeExecutions(reply, PendingPurgeScan::default())
        }
        Job::PurgeExecution { reply, .. } => Pending::PurgeExecution(reply, None),
        Job::Collect { reply, .. } => Pending::Collect(reply, CollectReport::default()),
        Job::Check { reply, .. } => Pending::Check(reply, ConsistencyReport::default()),
        Job::Flush(reply) => Pending::Flush(reply),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the shard worker dispatches one atomic transaction across all protocol operations"
)]
fn apply_batch(
    database: &Database,
    batch: Vec<Job>,
    config: ShardConfig,
    counters: &Counters,
    live_objects: &AtomicU64,
    live_bytes: &AtomicU64,
) -> Result<()> {
    let mut txn = match database.begin_write() {
        Ok(txn) => txn,
        Err(error) => {
            let error = StoreError::from(error);
            for job in batch {
                job_to_failed_pending(job).fail(&error);
            }
            return Err(error);
        }
    };
    if let Err(error) = txn.set_durability(if config.durable {
        Durability::Immediate
    } else {
        Durability::None
    }) {
        let error = StoreError::from(error);
        let _ = txn.abort();
        for job in batch {
            job_to_failed_pending(job).fail(&error);
        }
        return Err(error);
    }

    let mut pending = Vec::with_capacity(batch.len());
    let mut batch_metrics = BatchMetrics::default();
    let enforce_capacity = batch.iter().any(|job| {
        matches!(
            job,
            Job::Create(..) | Job::CreateAuthorizedChild(..) | Job::Cas(..)
        )
    });
    let mut failure: Option<StoreError> = None;

    for job in batch {
        if failure.is_some() {
            // Once the transaction is doomed, later jobs are not applied; they
            // are failed alongside it so that no caller sees a partial result.
            pending.push(job_to_failed_pending(job));
            continue;
        }

        let applied: core::result::Result<Pending, (Pending, StoreError)> = match job {
            Job::Create(command, reply) => match engine::create(&txn, &command) {
                Ok(outcome) => {
                    batch_metrics.record(&outcome);
                    Ok(Pending::Outcome(reply, outcome))
                }
                Err(error) => Err((Pending::Outcome(reply, Outcome::Unavailable), error)),
            },
            Job::AuthorizeChild(command, reply) => match engine::authorize_child(&txn, &command) {
                Ok(permit) => Ok(Pending::Permit(reply, permit.map(Box::new))),
                Err(error) => Err((Pending::Permit(reply, None), error)),
            },
            Job::CreateAuthorizedChild(command, permit, reply) => {
                match engine::create_authorized_child(&txn, &command, &permit) {
                    Ok(outcome) => {
                        batch_metrics.record(&outcome);
                        Ok(Pending::Outcome(reply, outcome))
                    }
                    Err(error) => Err((Pending::Outcome(reply, Outcome::Unavailable), error)),
                }
            }
            Job::ConfirmChild {
                anchor,
                child,
                body,
                now,
                reply,
            } => match engine::confirm_child(&txn, anchor, child, body, now) {
                Ok(confirmed) => Ok(Pending::Bool(reply, confirmed)),
                Err(error) => Err((Pending::Bool(reply, false), error)),
            },
            Job::ClaimInvitation {
                invitation,
                claim,
                reply,
            } => match engine::claim_invitation(&txn, invitation, claim) {
                Ok(claimed) => Ok(Pending::Bool(reply, claimed)),
                Err(error) => Err((Pending::Bool(reply, false), error)),
            },
            Job::CancelChildAuthorization { permit, reply } => {
                match engine::cancel_child_authorization(&txn, &permit) {
                    Ok(cancelled) => Ok(Pending::Bool(reply, cancelled)),
                    Err(error) => Err((Pending::Bool(reply, false), error)),
                }
            }
            Job::Cas(command, reply) => match engine::compare_and_swap(&txn, &command) {
                Ok(outcome) => {
                    batch_metrics.record(&outcome);
                    Ok(Pending::Outcome(reply, outcome))
                }
                Err(error) => Err((Pending::Outcome(reply, Outcome::Unavailable), error)),
            },
            Job::AuthorizePurge(command, reply) => match engine::authorize_purge(&txn, &command) {
                Ok(authorization) => {
                    batch_metrics.record(&authorization.outcome);
                    Ok(Pending::AuthorizedPurge(reply, Box::new(authorization)))
                }
                Err(error) => Err((
                    Pending::AuthorizedPurge(
                        reply,
                        Box::new(AuthorizedPurge {
                            outcome: Outcome::Unavailable,
                            execution: None,
                        }),
                    ),
                    error,
                )),
            },
            Job::PurgeTargets {
                anchor,
                targets,
                now,
                cause,
                absolute_max_expiry,
                reply,
            } => {
                match engine::purge_targets(&txn, anchor, &targets, now, cause, absolute_max_expiry)
                {
                    Ok(accounted) => {
                        batch_metrics.usage_dirty = true;
                        Ok(Pending::Bool(reply, accounted))
                    }
                    Err(error) => Err((Pending::Bool(reply, false), error)),
                }
            }
            Job::PurgeOperationTargets {
                anchor,
                operation_id,
                targets,
                now,
                cause,
                absolute_max_expiry,
                reply,
            } => match engine::purge_operation_targets(
                &txn,
                anchor,
                operation_id,
                &targets,
                now,
                cause,
                absolute_max_expiry,
            ) {
                Ok(report) => {
                    if report.removed_count > 0 {
                        batch_metrics.usage_dirty = true;
                    }
                    Ok(Pending::PurgeTargetReport(reply, report))
                }
                Err(error) => Err((
                    Pending::PurgeTargetReport(reply, PurgeTargetReport::default()),
                    error,
                )),
            },
            Job::AccountPurgedChildren {
                anchor,
                targets,
                reply,
            } => match engine::account_purged_children(&txn, anchor, &targets) {
                Ok(accounted) => Ok(Pending::Bool(reply, accounted)),
                Err(error) => Err((Pending::Bool(reply, false), error)),
            },
            Job::CompletePurgeBatch {
                execution,
                targets,
                removed_count,
                missing_count,
                reply,
            } => match engine::complete_purge_batch(
                &txn,
                &execution,
                &targets,
                removed_count,
                missing_count,
            ) {
                Ok(completed) => Ok(Pending::Bool(reply, completed)),
                Err(error) => Err((Pending::Bool(reply, false), error)),
            },
            Job::MarkPurgeTerminal {
                execution,
                proof,
                reply,
            } => match engine::mark_purge_terminal_signed(&txn, &execution, &proof) {
                Ok(marked) => {
                    batch_metrics.usage_dirty = true;
                    Ok(Pending::Bool(reply, marked))
                }
                Err(error) => Err((Pending::Bool(reply, false), error)),
            },
            Job::AdvanceTerminalSync {
                execution,
                synchronized_count,
                reply,
            } => match engine::advance_terminal_sync(&txn, &execution, synchronized_count) {
                Ok(completed) => Ok(Pending::Bool(reply, completed)),
                Err(error) => Err((Pending::Bool(reply, false), error)),
            },
            Job::Collect { now, budget, reply } => match engine::collect(&txn, now, budget) {
                Ok(report) => {
                    if report.objects_expired > 0 {
                        batch_metrics.collected = batch_metrics
                            .collected
                            .saturating_add(report.objects_expired as u64);
                        batch_metrics.usage_dirty = true;
                    }
                    Ok(Pending::Collect(reply, report))
                }
                Err(error) => Err((Pending::Collect(reply, CollectReport::default()), error)),
            },
            Job::PendingPurges { budget, reply } => match engine::pending_purges(&txn, budget) {
                Ok(executions) => Ok(Pending::PurgeExecutions(reply, executions)),
                Err(error) => Err((
                    Pending::PurgeExecutions(reply, PendingPurgeScan::default()),
                    error,
                )),
            },
            Job::PurgeExecution {
                anchor,
                operation_id,
                reply,
            } => match engine::purge_execution(&txn, anchor, operation_id) {
                Ok(execution) => Ok(Pending::PurgeExecution(reply, execution)),
                Err(error) => Err((Pending::PurgeExecution(reply, None), error)),
            },
            Job::Check { repair, reply } => {
                batch_metrics.usage_dirty |= repair;
                match engine::check(&txn, repair) {
                    Ok(report) => Ok(Pending::Check(reply, report)),
                    Err(error) => Err((Pending::Check(reply, ConsistencyReport::default()), error)),
                }
            }
            Job::Flush(reply) => Ok(Pending::Flush(reply)),
        };

        match applied {
            Ok(item) => pending.push(item),
            Err((failed_item, error)) => {
                pending.push(failed_item);
                failure = Some(error);
            }
        }
    }

    if let Some(error) = failure {
        let _ = txn.abort();
        for item in pending {
            item.fail(&error);
        }
        return Err(error);
    }

    // Reserve growth before commit. Credit shrinkage only after durability.
    // A disconnected requester cannot abandon the shard writer's reservation.
    let commit = (|| -> Result<()> {
        if !batch_metrics.usage_dirty {
            txn.commit()?;
            return Ok(());
        }
        let objects = txn.open_table(engine::META)?.len()?;
        let bytes = engine::live_bytes(&txn)?;
        if config.max_objects.is_some() || config.max_bytes.is_some() {
            let previous_objects = live_objects.load(Ordering::Relaxed);
            let previous_bytes = live_bytes.load(Ordering::Relaxed);
            let growth = (
                objects.saturating_sub(previous_objects),
                bytes.saturating_sub(previous_bytes),
            );
            {
                let mut total = counters
                    .reserved_usage
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let next_objects = total
                    .0
                    .checked_add(growth.0)
                    .ok_or(StoreError::StorageFull)?;
                let next_bytes = total
                    .1
                    .checked_add(growth.1)
                    .ok_or(StoreError::StorageFull)?;
                if enforce_capacity
                    && ((growth.0 > 0 && config.max_objects.is_some_and(|max| next_objects > max))
                        || (growth.1 > 0 && config.max_bytes.is_some_and(|max| next_bytes > max)))
                {
                    return Err(StoreError::StorageFull);
                }
                *total = (next_objects, next_bytes);
            }
            let result = txn.commit();
            let mut total = counters
                .reserved_usage
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = result {
                total.0 -= growth.0;
                total.1 -= growth.1;
                return Err(error.into());
            }
            total.0 -= previous_objects.saturating_sub(objects);
            total.1 -= previous_bytes.saturating_sub(bytes);
        } else {
            txn.commit()?;
        }
        live_objects.store(objects, Ordering::Relaxed);
        live_bytes.store(bytes, Ordering::Relaxed);
        Ok(())
    })();
    match commit {
        Ok(()) => {
            batch_metrics.commit_to(counters);
            for item in pending {
                item.release();
            }
            Ok(())
        }
        Err(error) => {
            for item in pending {
                item.fail(&error);
            }
            Err(error)
        }
    }
}
