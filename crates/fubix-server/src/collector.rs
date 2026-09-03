//! The background expiry collector.
//!
//! Collection is a queued job on each shard's writer, bounded by a budget, so it
//! competes with ordinary mutations on equal terms rather than blocking them.
//! §6.2.25 records the alternative: a collector that scans every record while
//! holding a global lock, turning collection latency into API latency.
//!
//! The loop is adaptive in one direction only. When a pass reports that its
//! budget was exhausted, the next pass follows immediately rather than waiting
//! out the interval, so a backlog drains at full speed; when there is nothing to
//! do, it waits the full interval and costs nothing.

use std::sync::Arc;
use std::time::Duration;

use fubix_store::Store;
use tokio::sync::watch;

use crate::config::CollectionConfig;
use crate::state::Clock;

/// Runs collection until `shutdown` is signalled.
pub async fn run(
    store: Arc<Store>,
    clock: Clock,
    config: CollectionConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let interval = Duration::from_secs(config.interval_secs.max(1));
    loop {
        let report = match store.collect(clock.now(), config.budget_per_shard).await {
            Ok(report) => report,
            Err(error) => {
                tracing::error!(error = %error, "collection pass failed");
                // One malformed or temporarily unavailable destructive
                // operation must not permanently disable the service's
                // retention boundary. Store::collect still advances ordinary
                // expiry work before returning a deferred operation error; wait
                // before retrying so a persistent fault cannot busy-spin.
                tokio::select! {
                    () = tokio::time::sleep(interval) => {}
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
                continue;
            }
        };

        if !report.is_empty() {
            tracing::info!(
                objects = report.objects_expired,
                tombstones = report.tombstones_released,
                nonces = report.nonces_reclaimed,
                purge_batches = report.purge_batches_reclaimed,
                "collected"
            );
        }

        // A backlog drains at full speed; an idle service waits.
        let delay = if report.more_work && report.made_progress() {
            Duration::from_millis(0)
        } else {
            interval
        };
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    tracing::debug!("collector stopped");
}
