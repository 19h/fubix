//! `fubixd` — the fubix Drop service.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fubix_server::{Clock, Config, ServerError, build_state, serve};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "fubixd", version, about = "The fubix Drop service", long_about = None)]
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
    /// Print the effective configuration as TOML.
    Config,
    /// Check store consistency and exit.
    Check {
        /// Repair anything found rather than only reporting it.
        #[arg(long)]
        repair: bool,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("FUBIX_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        )
        // Timestamps in service logs are an activity fingerprint of the operator,
        // not of any user, so they are kept; nothing that identifies an object is
        // ever a field. See the crate documentation on what "no logs" means.
        .with_target(false)
        .init();

    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %error, "fubixd failed");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), ServerError> {
    let config = match &cli.config {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(fubix_server::ConfigError::from)?;
            Config::from_toml(&text)?
        }
        None => Config::default(),
    };

    match cli.command.unwrap_or(Command::Run) {
        Command::Config => {
            println!("{}", config.to_toml());
            Ok(())
        }
        Command::Check { repair } => {
            let state = build_state(config, Clock::System)?;
            let report = state.store().check(repair).await?;
            println!("objects            {}", report.objects);
            println!("tombstones         {}", report.tombstones);
            println!("missing payloads   {}", report.missing_payloads);
            println!("orphan payloads    {}", report.orphan_payloads);
            println!("missing index      {}", report.missing_index);
            println!("orphan index       {}", report.orphan_index);
            println!(
                "consistent         {}",
                if report.is_consistent() { "yes" } else { "NO" }
            );
            Ok(())
        }
        Command::Run => {
            let listen = config.listen;
            let state = build_state(config, Clock::System)?;

            if state.config().storage.repair_on_open {
                let report = state.store().check(true).await?;
                if !report.is_consistent() {
                    tracing::warn!(
                        missing_payloads = report.missing_payloads,
                        orphan_payloads = report.orphan_payloads,
                        missing_index = report.missing_index,
                        orphan_index = report.orphan_index,
                        "repaired inconsistencies at startup"
                    );
                }
            }

            let listener = tokio::net::TcpListener::bind(listen).await?;
            let bound = listener.local_addr()?;
            tracing::info!(
                address = %bound,
                shards = state.config().storage.shards,
                admission = state.config().admission.require_admission,
                "fubixd listening"
            );
            serve(state, listener, shutdown_signal()).await
        }
    }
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
