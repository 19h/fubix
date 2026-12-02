//! The background expiry collector.
//!
//! Collection is a queued job on each shard's writer, bounded by a budget, so it
//! competes with ordinary mutations on equal terms rather than blocking them.
//!
//! Errors on one shard or destructive operation are logged and counted without
//! starving backlog draining on healthy shards. Shutdown always preempts
//! zero-delay follow-up passes via `biased;` selection.

use std::sync::Arc;
use std::time::Duration;

use fubix_store::Store;
use tokio::sync::watch;

use crate::config::CollectionConfig;
use crate::ops::ServerMetrics;
use crate::state::Clock;

/// Runs collection until `shutdown` is signalled.
pub async fn run(
    store: Arc<Store>,
    clock: Clock,
    config: CollectionConfig,
    metrics: Option<Arc<ServerMetrics>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let interval = Duration::from_secs(config.interval_secs.max(1));
    loop {
        if *shutdown.borrow() {
            break;
        }
        let (report, deferred_error) = store
            .collect_detailed(clock.now(), config.budget_per_shard)
            .await;

        if let Some(m) = &metrics {
            ServerMetrics::inc(&m.collector_passes);
        }

        if let Some(error) = &deferred_error {
            if let Some(m) = &metrics {
                ServerMetrics::inc(&m.collector_errors);
            }
            tracing::error!(error = %error, "collection pass reported a deferred error");
        }

        if !report.is_empty() {
            tracing::info!(
                objects = report.objects_expired,
                tombstones = report.tombstones_released,
                nonces = report.nonces_reclaimed,
                nonce_claims = report.nonce_claims_reclaimed,
                child_permits = report.child_permits_reclaimed,
                invitation_claims = report.invitation_claims_reclaimed,
                purge_batches = report.purge_batches_reclaimed,
                "collected"
            );
        }

        // Healthy shards drain a backlog immediately even if one unrelated
        // shard reported a deferred error, while avoiding spin when no progress
        // was made.
        let delay = if report.more_work && report.made_progress() {
            Duration::from_millis(0)
        } else {
            interval
        };
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
    tracing::debug!("collector stopped");
}
