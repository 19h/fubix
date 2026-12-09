//! `fubix-witnessd` — independent append-only Merkle consistency witness daemon.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use fubix_witness::{WitnessConfig, WitnessStore, server};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "fubix-witnessd",
    version,
    about = "Independent append-only Merkle consistency witness daemon for fubix v10"
)]
struct Cli {
    /// Path to a TOML configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a dedicated owner-only (0600) witness Ed25519 signing seed file.
    InitKey {
        /// Output path for the 32-byte raw seed file.
        path: PathBuf,
    },
    /// Print the hex-encoded Ed25519 verifying key for out-of-band client pinning.
    Pubkey,
    /// Print the witness verifying key and current append-only tree size.
    Status,
    /// Start the witness HTTP server.
    Run,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::InitKey { path } = cli.command {
        return match WitnessStore::init_key_file(&path) {
            Ok(pubkey) => {
                println!(
                    "Generated witness key at {}\npublic_key={}",
                    path.display(),
                    data_encoding::HEXLOWER.encode(&pubkey.to_bytes())
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let config = match &cli.config {
        Some(path) => match WitnessConfig::load(path) {
            Ok(cfg) => cfg,
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => WitnessConfig::default(),
    };

    init_logging(config.json_logs);

    let store = match WitnessStore::open_bounded(
        &config.database,
        config.key_file.as_deref(),
        config.max_entries,
    ) {
        Ok(store) => Arc::new(store),
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    match cli.command {
        Command::InitKey { .. } => unreachable!("handled above"),
        Command::Pubkey => {
            println!(
                "{}",
                data_encoding::HEXLOWER.encode(&store.verifying_key().to_bytes())
            );
            ExitCode::SUCCESS
        }
        Command::Status => {
            println!(
                "witness_key={}\ntree_size={}\ndatabase={}",
                data_encoding::HEXLOWER.encode(&store.verifying_key().to_bytes()),
                store.tree_size(),
                config.database.display()
            );
            ExitCode::SUCCESS
        }
        Command::Run => {
            let shutdown = shutdown_signal();
            if let Err(error) = server::serve(config, store, shutdown).await {
                tracing::error!(error = %error, "witness server exited with error");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

fn init_logging(json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if json {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = core::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received; draining witness HTTP server");
}
