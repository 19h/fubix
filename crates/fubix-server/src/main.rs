//! `fubixd` — the fubix Drop service.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fubix_server::{Clock, Config, LogFormat, ServerError, build_state, serve};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "fubixd",
    version,
    about = "The fubix Drop service (AGPL-3.0-or-later; source: https://github.com/19h/fubix)",
    long_about = None
)]
struct Cli {
    /// Path to a TOML configuration file. Defaults are used when absent.
    #[arg(long, short, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the service. This is the default.
    Run,
    /// Validate and print the effective configuration as TOML.
    Config,
    /// Validate the configuration file and exit without opening the store.
    Validate,
    /// Check store consistency and exit (non-zero if inconsistent).
    Check {
        /// Repair anything found rather than only reporting it.
        #[arg(long)]
        repair: bool,
    },
    /// Compact every redb shard offline to reclaim free disk space.
    Compact,
    /// Flush and write a consistent backup of the manifest and all shards.
    Backup {
        /// Destination directory for the backup.
        destination: PathBuf,
    },
    /// Restore a backed-up store directory into an empty destination directory.
    Restore {
        /// Source backup directory.
        backup: PathBuf,
        /// Target store directory (must be empty or non-existent).
        destination: PathBuf,
    },
    /// Print store live/on-disk usage statistics and exit.
    Stats,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let loaded = match load_config(&cli) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("fubixd failed: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    init_logging(&loaded);

    match run(cli, loaded).await {
        Ok(code) => code,
        Err(error) => {
            tracing::error!(error = %error, "fubixd failed");
            std::process::ExitCode::FAILURE
        }
    }
}

fn load_config(cli: &Cli) -> Result<Config, ServerError> {
    match &cli.config {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(fubix_server::ConfigError::from)?;
            Ok(Config::from_toml(&text)?)
        }
        None => Ok(Config::default()),
    }
}

fn init_logging(config: &Config) {
    let env_format = std::env::var("FUBIX_LOG_FORMAT").ok();
    let json =
        matches!(env_format.as_deref(), Some("json")) || config.logging.format == LogFormat::Json;
    let filter = EnvFilter::try_from_env("FUBIX_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    if json {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_target(true)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }
}

async fn run(cli: Cli, mut config: Config) -> Result<std::process::ExitCode, ServerError> {
    match cli.command.unwrap_or(Command::Run) {
        Command::Validate => {
            config.validate()?;
            println!("configuration valid");
            Ok(std::process::ExitCode::SUCCESS)
        }
        Command::Config => {
            config.validate()?;
            println!("{}", config.to_toml()?);
            Ok(std::process::ExitCode::SUCCESS)
        }
        Command::Check { repair } => {
            // Never silently repair on open unless `--repair` was requested.
            config.storage.repair_on_open = false;
            let state = build_state(config, Clock::System)?;
            let report = state.store().check(repair).await?;
            print_consistency_report(&report);
            if report.is_consistent() {
                Ok(std::process::ExitCode::SUCCESS)
            } else {
                Ok(std::process::ExitCode::FAILURE)
            }
        }
        Command::Compact => {
            config.validate()?;
            let report = fubix_store::Store::compact_offline(&config.storage.to_store_config())?;
            let reclaimed = report.bytes_before.saturating_sub(report.bytes_after);
            println!("shards          {}", report.shards);
            println!("bytes before    {}", report.bytes_before);
            println!("bytes after     {}", report.bytes_after);
            println!("bytes reclaimed {reclaimed}");
            Ok(std::process::ExitCode::SUCCESS)
        }
        Command::Backup { destination } => {
            config.storage.repair_on_open = false;
            let state = build_state(config, Clock::System)?;
            state.store().backup(&destination).await?;
            println!("backup written to {}", destination.display());
            Ok(std::process::ExitCode::SUCCESS)
        }
        Command::Restore {
            backup,
            destination,
        } => {
            let shards = fubix_store::Store::restore_offline(&backup, &destination)?;
            println!(
                "restored {shards} shard(s) from {} to {}",
                backup.display(),
                destination.display()
            );
            Ok(std::process::ExitCode::SUCCESS)
        }
        Command::Stats => {
            config.storage.repair_on_open = false;
            let state = build_state(config, Clock::System)?;
            let usage = state.store().usage();
            println!("shards          {}", usage.shard_count);
            println!("live objects    {}", usage.live_objects);
            println!("live bytes      {}", usage.live_bytes);
            println!("disk bytes      {}", usage.disk_bytes);
            if let Some(free) = usage.free_disk_bytes {
                println!("free disk bytes {free}");
            }
            Ok(std::process::ExitCode::SUCCESS)
        }
        Command::Run => {
            let listen = config.listen;
            let state = build_state(config, Clock::System)?;

            // Log any anomalies repaired during `Store::open` without
            // triggering a redundant third full-database scan.
            let startup = state.store().startup_report();
            if !startup.is_consistent() {
                tracing::warn!(
                    missing_payloads = startup.missing_payloads,
                    orphan_payloads = startup.orphan_payloads,
                    missing_index = startup.missing_index,
                    orphan_index = startup.orphan_index,
                    malformed_purge_operations = startup.malformed_purge_operations,
                    "repaired inconsistencies at startup"
                );
            }

            let listener = tokio::net::TcpListener::bind(listen).await?;
            let bound = listener.local_addr()?;
            tracing::info!(
                address = %bound,
                shards = state.config().storage.shards,
                admission = state.config().admission.require_admission,
                tls = state.config().tls.cert_path.is_some(),
                "fubixd listening"
            );
            serve(state, listener, shutdown_signal()).await?;
            Ok(std::process::ExitCode::SUCCESS)
        }
    }
}

fn print_consistency_report(report: &fubix_store::ConsistencyReport) {
    println!("objects                      {}", report.objects);
    println!("tombstones                   {}", report.tombstones);
    println!("missing payloads             {}", report.missing_payloads);
    println!("orphan payloads              {}", report.orphan_payloads);
    println!("missing index                {}", report.missing_index);
    println!("orphan index                 {}", report.orphan_index);
    println!("purge operations             {}", report.purge_operations);
    println!(
        "malformed purge operations   {}",
        report.malformed_purge_operations
    );
    println!(
        "missing purge expiry         {}",
        report.missing_purge_expiry
    );
    println!("missing purge work           {}", report.missing_purge_work);
    println!("orphan purge work            {}", report.orphan_purge_work);
    println!(
        "conflicting purge state      {}",
        report.conflicting_purge_state
    );
    println!(
        "orphan purge expiry          {}",
        report.orphan_purge_expiry
    );
    println!(
        "invalid purge dispositions   {}",
        report.invalid_purge_dispositions
    );
    println!(
        "malformed terminal evidence  {}",
        report.malformed_terminal_evidence
    );
    println!(
        "stale collection cursors     {}",
        report.stale_collection_cursors
    );
    println!(
        "consistent                   {}",
        if report.is_consistent() { "yes" } else { "NO" }
    );
}

/// Resolves on the first `SIGINT` or `SIGTERM`.
async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}
