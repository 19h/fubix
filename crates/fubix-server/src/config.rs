//! Server configuration.
//!
//! Every value that affects a security property carries its rationale here, so
//! that an operator changing it can see what they are trading away. The default
//! is deliberately loopback-only; this repository does not expose an incomplete
//! public-deployment profile.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Address to listen on.
    pub listen: SocketAddr,
    /// Storage settings.
    pub storage: StorageConfig,
    /// Request admission and abuse controls.
    pub admission: AdmissionConfig,
    /// Transport limits and timeouts.
    pub limits: LimitsConfig,
    /// Background collection.
    pub collection: CollectionConfig,
    /// Optional static application shell.
    pub shell: ShellConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8788)),
            storage: StorageConfig::default(),
            admission: AdmissionConfig::default(),
            limits: LimitsConfig::default(),
            collection: CollectionConfig::default(),
            shell: ShellConfig::default(),
        }
    }
}

impl Config {
    /// Parses a configuration from TOML.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|error| ConfigError::Parse(error.to_string()))
    }

    /// Renders the configuration as TOML, for `fubixd config`.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }

    /// Rejects combinations that cannot deliver what they appear to promise.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.storage.shards == 0 || !self.storage.shards.is_power_of_two() {
            return Err(ConfigError::Invalid(
                "storage.shards must be a power of two",
            ));
        }
        if self.limits.max_body_bytes < (1 << 12) {
            return Err(ConfigError::Invalid(
                "limits.max_body_bytes is below one padding class",
            ));
        }
        if self.admission.proof_of_work_difficulty > fubix_proto::crypto::pow::MAX_DIFFICULTY {
            return Err(ConfigError::Invalid(
                "admission difficulty exceeds the protocol maximum",
            ));
        }
        if self.collection.budget_per_shard == 0 {
            return Err(ConfigError::Invalid(
                "collection.budget_per_shard must be greater than zero",
            ));
        }
        if self.collection.budget_per_shard > 4096 {
            return Err(ConfigError::Invalid(
                "collection.budget_per_shard exceeds the reviewed maximum of 4096",
            ));
        }
        if !self.listen.ip().is_loopback() {
            return Err(ConfigError::Invalid(
                "public listeners are disabled until global storage/egress budgets and one-use admission are implemented",
            ));
        }
        if !self.storage.durable {
            return Err(ConfigError::Invalid(
                "storage.durable = false discards acknowledged writes on power loss",
            ));
        }
        Ok(())
    }
}

/// Storage settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// Directory holding the shard databases.
    pub path: PathBuf,
    /// Number of shards; must be a power of two.
    pub shards: usize,
    /// Largest number of mutations coalesced into one durable commit.
    pub max_batch: usize,
    /// Depth of each shard's write queue, which is the backpressure point.
    pub queue_depth: usize,
    /// Page cache per shard, in bytes.
    pub cache_bytes: usize,
    /// Whether each commit is fsynced. Never `false` in a deployment.
    pub durable: bool,
    /// Whether to repair cross-table inconsistencies at startup.
    pub repair_on_open: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("./fubix-data"),
            shards: fubix_store::DEFAULT_SHARDS,
            max_batch: fubix_store::DEFAULT_MAX_BATCH,
            queue_depth: fubix_store::DEFAULT_QUEUE_DEPTH,
            cache_bytes: fubix_store::DEFAULT_CACHE_BYTES,
            durable: true,
            repair_on_open: true,
        }
    }
}

impl StorageConfig {
    /// Converts into the store's own configuration.
    pub fn to_store_config(&self) -> fubix_store::StoreConfig {
        let mut config = fubix_store::StoreConfig::new(&self.path);
        config.shards = self.shards;
        config.max_batch = self.max_batch;
        config.queue_depth = self.queue_depth;
        config.cache_bytes = self.cache_bytes;
        config.durable = self.durable;
        config.repair_on_open = self.repair_on_open;
        config
    }
}

/// Anonymous admission control (§21).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdmissionConfig {
    /// Whether creation requires admission material at all.
    ///
    /// `false` is appropriate only for a private deployment. A public
    /// content-blind write service without admission control is an inexpensive
    /// storage and bandwidth primitive for anyone who finds it (§5.1.5).
    pub require_admission: bool,
    /// Baseline puzzle difficulty, in leading zero bits.
    pub proof_of_work_difficulty: u8,
    /// How long a puzzle remains valid, in seconds.
    ///
    /// Puzzles are bound to a time bucket rather than stored, so the server holds
    /// no per-client state and a puzzle cannot be minted by a client.
    pub challenge_window_secs: u64,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            require_admission: true,
            // About one million hashes before size weighting. This remains a
            // speed bump, not an equitable or sufficient abuse-control system.
            proof_of_work_difficulty: 20,
            challenge_window_secs: 600,
        }
    }
}

/// Transport limits (§16.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Largest request body accepted, in bytes.
    pub max_body_bytes: usize,
    /// Whole-request timeout, in seconds.
    pub request_timeout_secs: u64,
    /// Largest number of requests processed at once.
    pub max_concurrent_requests: usize,
    /// Minimum latency of a failure response, in milliseconds.
    ///
    /// §16.3 requires that missing, expired, deleted, and unauthorized be
    /// indistinguishable in *coarse timing* as well as in content. Without a
    /// floor, a storage hit and a storage miss are separable by a stopwatch.
    pub failure_latency_floor_ms: u64,
    /// Random jitter added to the failure floor, in milliseconds.
    pub failure_latency_jitter_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            // One padding class above the largest object, plus framing.
            max_body_bytes: (5 << 20),
            request_timeout_secs: 30,
            max_concurrent_requests: 64,
            failure_latency_floor_ms: 25,
            failure_latency_jitter_ms: 10,
        }
    }
}

/// Background collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CollectionConfig {
    /// Seconds between collection passes.
    pub interval_secs: u64,
    /// Largest number of index entries examined per shard per pass.
    pub budget_per_shard: usize,
}

impl Default for CollectionConfig {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            budget_per_shard: 4096,
        }
    }
}

/// The optional static application shell.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShellConfig {
    /// Directory of static assets to serve at `/`.
    ///
    /// §10.2: the shell is generic and immutable. It contains no locator, no
    /// key, and no per-object content; everything that identifies a Drop is
    /// parsed locally from the URL fragment.
    pub directory: Option<PathBuf>,
}

/// A configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The TOML did not parse, or contained unknown keys.
    #[error("configuration is not valid TOML: {0}")]
    Parse(String),
    /// The configuration parsed but is not usable.
    #[error("configuration is not usable: {0}")]
    Invalid(&'static str),
    /// The configuration file could not be read.
    #[error("cannot read configuration: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn defaults_round_trip_through_toml() {
        let rendered = Config::default().to_toml();
        let parsed = Config::from_toml(&rendered).unwrap();
        assert_eq!(parsed.listen, Config::default().listen);
        assert_eq!(parsed.storage.shards, Config::default().storage.shards);
    }

    #[test]
    fn unknown_keys_are_refused_rather_than_ignored() {
        let error = Config::from_toml("nonsense = true").unwrap_err();
        assert!(matches!(error, ConfigError::Parse(_)));
    }

    #[test]
    fn configurations_that_cannot_deliver_are_refused() {
        let mut config = Config::default();
        config.storage.shards = 3;
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.storage.durable = false;
        assert!(
            config.validate().is_err(),
            "non-durable storage must not be configurable"
        );

        let mut config = Config::default();
        config.limits.max_body_bytes = 100;
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.admission.proof_of_work_difficulty = 200;
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.collection.budget_per_shard = 0;
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.collection.budget_per_shard = 4097;
        assert!(config.validate().is_err());
    }

    #[test]
    fn public_listeners_are_blocked_even_with_a_stronger_puzzle() {
        let config = Config {
            listen: SocketAddr::from(([0, 0, 0, 0], 8788)),
            admission: AdmissionConfig {
                require_admission: true,
                proof_of_work_difficulty: 32,
                ..AdmissionConfig::default()
            },
            ..Config::default()
        };

        let error = config.validate().unwrap_err();
        assert!(
            matches!(error, ConfigError::Invalid(message) if message.contains("public listeners are disabled"))
        );
    }
}
