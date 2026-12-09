//! Witness daemon configuration.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Configuration for `fubix-witnessd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    /// Listen address (e.g. `127.0.0.1:8790` behind a TLS reverse proxy).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Path to the durable `redb` append-only Merkle log database.
    #[serde(default = "default_database")]
    pub database: PathBuf,
    /// Optional path to a dedicated owner-only (`0600`) 32-byte Ed25519 seed file.
    /// When omitted, a dedicated key is generated once and persisted inside the
    /// database's `META` table.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Maximum concurrent in-flight HTTP requests.
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,
    /// Per-request timeout in seconds.
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Maximum committed log entries before admission stops.
    #[serde(default = "default_max_entries")]
    pub max_entries: u64,
    /// Emit structured JSON logs when true.
    #[serde(default)]
    pub json_logs: bool,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8790))
}

const fn default_max_entries() -> u64 {
    2_000_000
}

fn default_database() -> PathBuf {
    PathBuf::from("./witness.redb")
}

const fn default_max_in_flight() -> usize {
    256
}

const fn default_request_timeout_secs() -> u64 {
    15
}

impl Default for WitnessConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            database: default_database(),
            key_file: None,
            max_in_flight: default_max_in_flight(),
            request_timeout_secs: default_request_timeout_secs(),
            max_entries: default_max_entries(),
            json_logs: false,
        }
    }
}

impl WitnessConfig {
    /// Reads and validates a TOML configuration file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let config: Self = toml::from_str(&raw)
            .map_err(|error| format!("invalid witness config {}: {error}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_entries == 0 {
            return Err("max_entries must be positive".into());
        }
        if self.max_in_flight == 0 {
            return Err("max_in_flight must be greater than zero".into());
        }
        if self.request_timeout_secs == 0 {
            return Err("request_timeout_secs must be greater than zero".into());
        }
        Ok(())
    }

    /// Per-request timeout as a `Duration`.
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }
}
