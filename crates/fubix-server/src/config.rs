//! Server configuration.
//!
//! Every value that affects a security property carries its rationale here, so
//! that an operator changing it can see what they are trading away. Loopback
//! remains the safe default; binding a non-loopback address requires explicit
//! global storage/egress budgets, admission control, and TLS or onion-service
//! transport declaration.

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
    /// Transport security (native TLS, reverse-proxy TLS, or Tor onion service).
    pub tls: TlsConfig,
    /// Optional loopback-only internal operations listener (`/livez`, `/readyz`, `/metrics`).
    pub ops: OpsConfig,
    /// Structured logging settings.
    pub logging: LoggingConfig,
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
            tls: TlsConfig::default(),
            ops: OpsConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl Config {
    /// Parses a configuration from TOML.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|error| ConfigError::Parse(error.to_string()))
    }

    /// Renders the configuration as TOML, for `fubixd config`.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|error| ConfigError::Parse(error.to_string()))
    }

    /// Rejects combinations that cannot deliver what they appear to promise.
    #[expect(
        clippy::too_many_lines,
        reason = "configuration validation checks every security guardrail explicitly"
    )]
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.storage.shards == 0
            || !self.storage.shards.is_power_of_two()
            || self.storage.shards > 1024
        {
            return Err(ConfigError::Invalid(
                "storage.shards must be a power of two between 1 and 1024",
            ));
        }
        if self.storage.max_batch == 0 {
            return Err(ConfigError::Invalid(
                "storage.max_batch must be greater than zero",
            ));
        }
        if self.storage.queue_depth == 0 {
            return Err(ConfigError::Invalid(
                "storage.queue_depth must be greater than zero",
            ));
        }
        if self.limits.max_body_bytes < (1 << 12) {
            return Err(ConfigError::Invalid(
                "limits.max_body_bytes is below one padding class",
            ));
        }
        if self.limits.request_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "limits.request_timeout_secs must be greater than zero",
            ));
        }
        if self.limits.header_read_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "limits.header_read_timeout_secs must be greater than zero",
            ));
        }
        if self.limits.max_concurrent_requests == 0 {
            return Err(ConfigError::Invalid(
                "limits.max_concurrent_requests must be greater than zero",
            ));
        }
        if self.limits.max_connections == 0 {
            return Err(ConfigError::Invalid(
                "limits.max_connections must be greater than zero",
            ));
        }
        if self.limits.http2_max_concurrent_streams == 0 {
            return Err(ConfigError::Invalid(
                "limits.http2_max_concurrent_streams must be greater than zero",
            ));
        }
        let max_floor_ms = self
            .limits
            .failure_latency_floor_ms
            .saturating_add(self.limits.failure_latency_jitter_ms);
        if max_floor_ms >= self.limits.request_timeout_secs.saturating_mul(1000) {
            return Err(ConfigError::Invalid(
                "failure latency floor plus jitter must be below limits.request_timeout_secs",
            ));
        }
        if self.admission.proof_of_work_difficulty > fubix_proto::crypto::pow::MAX_DIFFICULTY {
            return Err(ConfigError::Invalid(
                "admission difficulty exceeds the protocol maximum",
            ));
        }
        if self.admission.challenge_window_secs == 0 {
            return Err(ConfigError::Invalid(
                "admission.challenge_window_secs must be greater than zero",
            ));
        }
        if self.admission.max_spent_pow_entries < 1024 {
            return Err(ConfigError::Invalid(
                "admission.max_spent_pow_entries must be at least 1024",
            ));
        }
        if self.collection.interval_secs == 0 {
            return Err(ConfigError::Invalid(
                "collection.interval_secs must be greater than zero",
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
        if self.tls.cert_path.is_some() != self.tls.key_path.is_some() {
            return Err(ConfigError::Invalid(
                "tls.cert_path and tls.key_path must both be set when enabling native TLS",
            ));
        }
        if let Some(ops_addr) = self.ops.listen
            && !ops_addr.ip().is_loopback()
        {
            return Err(ConfigError::Invalid(
                "ops.listen must bind to a loopback address only",
            ));
        }
        if !self.listen.ip().is_loopback() || self.tls.terminated_by_proxy || self.tls.onion_service
        {
            let budgets_ready = self.admission.require_admission
                && self.storage.max_total_bytes.is_some_and(|v| v > 0)
                && self
                    .admission
                    .max_egress_bytes_per_sec
                    .is_some_and(|v| v > 0);
            if !budgets_ready {
                return Err(ConfigError::Invalid(
                    "public listeners are disabled unless admission.require_admission, storage.max_total_bytes, and admission.max_egress_bytes_per_sec are configured",
                ));
            }
            let transport_secured = self.tls.cert_path.is_some()
                || self.tls.terminated_by_proxy
                || self.tls.onion_service;
            if !transport_secured {
                return Err(ConfigError::Invalid(
                    "public listeners require native TLS ([tls] cert_path/key_path), tls.terminated_by_proxy = true, or tls.onion_service = true",
                ));
            }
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
    /// Optional global live payload-byte cap across all shards.
    pub max_total_bytes: Option<u64>,
    /// Optional global live object-count cap across all shards.
    pub max_total_objects: Option<u64>,
    /// Optional minimum free filesystem bytes reserved so `redb` CoW commits
    /// for deletes and collection cannot deadlock on ENOSPC.
    pub min_free_disk_bytes: Option<u64>,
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
            max_total_bytes: None,
            max_total_objects: None,
            min_free_disk_bytes: None,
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
        config.max_total_bytes = self.max_total_bytes;
        config.max_total_objects = self.max_total_objects;
        config.min_free_disk_bytes = self.min_free_disk_bytes;
        config
    }
}

/// Anonymous admission control (§21) and egress budgeting.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdmissionConfig {
    /// Whether creation requires admission material at all.
    pub require_admission: bool,
    /// Baseline puzzle difficulty, in leading zero bits.
    pub proof_of_work_difficulty: u8,
    /// How long a puzzle remains valid, in seconds.
    pub challenge_window_secs: u64,
    /// Maximum one-use spent PoW digests retained per active time bucket.
    pub max_spent_pow_entries: usize,
    /// Optional sustained global egress bandwidth cap in bytes per second.
    pub max_egress_bytes_per_sec: Option<u64>,
    /// Optional global egress burst allowance in bytes.
    pub egress_burst_bytes: Option<u64>,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            require_admission: true,
            proof_of_work_difficulty: 20,
            challenge_window_secs: 600,
            max_spent_pow_entries: 65_536,
            max_egress_bytes_per_sec: None,
            egress_burst_bytes: None,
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
    /// Maximum time to read HTTP/1 request headers (Slowloris defense).
    pub header_read_timeout_secs: u64,
    /// Idle keep-alive timeout, in seconds.
    pub idle_timeout_secs: u64,
    /// Maximum seconds to wait for in-flight requests during graceful shutdown.
    pub shutdown_timeout_secs: u64,
    /// Maximum concurrent active API/storage operations.
    pub max_concurrent_requests: usize,
    /// Maximum concurrent open TCP/TLS client connections.
    pub max_connections: usize,
    /// Maximum concurrent HTTP/2 streams per connection.
    pub http2_max_concurrent_streams: u32,
    /// Minimum latency of a failure response, in milliseconds.
    pub failure_latency_floor_ms: u64,
    /// Random jitter added to the failure floor, in milliseconds.
    pub failure_latency_jitter_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: (5 << 20),
            request_timeout_secs: 30,
            header_read_timeout_secs: 10,
            idle_timeout_secs: 60,
            shutdown_timeout_secs: 15,
            max_concurrent_requests: 64,
            max_connections: 512,
            http2_max_concurrent_streams: 64,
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
    pub directory: Option<PathBuf>,
}

/// Transport security settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain for native `rustls` HTTPS termination.
    pub cert_path: Option<PathBuf>,
    /// PEM private key for native `rustls` HTTPS termination.
    pub key_path: Option<PathBuf>,
    /// Set `true` when TLS is terminated by a trusted reverse proxy in front of `fubixd`.
    pub terminated_by_proxy: bool,
    /// Emit `Strict-Transport-Security` (HSTS) headers. Automatically enabled
    /// when native TLS is active.
    pub enable_hsts: bool,
    /// Set `true` when serving over an HTTP Tor v3 `.onion` service (omits CSP
    /// `upgrade-insecure-requests` so browsers do not break `.onion` asset fetches).
    pub onion_service: bool,
}

impl TlsConfig {
    /// Whether HSTS should be emitted on responses.
    pub const fn should_send_hsts(&self) -> bool {
        (self.enable_hsts || self.cert_path.is_some()) && !self.onion_service
    }
}

/// Internal operations endpoints (`/livez`, `/readyz`, `/metrics`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpsConfig {
    /// Optional loopback address for internal health and Prometheus metrics.
    pub listen: Option<SocketAddr>,
}

/// Structured logging format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable text logs.
    #[default]
    Text,
    /// Machine-parseable JSON log lines.
    Json,
}

/// Logging settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Output format (`text` or `json`).
    pub format: LogFormat,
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
        let rendered = Config::default().to_toml().unwrap();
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
        assert!(config.validate().is_err());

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

        let mut config = Config::default();
        config.ops.listen = Some(SocketAddr::from(([0, 0, 0, 0], 9090)));
        assert!(config.validate().is_err());
    }

    #[test]
    fn public_listeners_are_blocked_without_budgets_and_tls() {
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

    #[test]
    fn public_listeners_succeed_when_all_guardrails_are_configured() {
        let mut config = Config {
            listen: SocketAddr::from(([0, 0, 0, 0], 8443)),
            ..Config::default()
        };
        config.storage.max_total_bytes = Some(10 << 30);
        config.storage.min_free_disk_bytes = Some(1 << 30);
        config.admission.max_egress_bytes_per_sec = Some(50 << 20);
        config.tls.terminated_by_proxy = true;
        config.tls.enable_hsts = true;
        config.ops.listen = Some(SocketAddr::from(([127, 0, 0, 1], 9090)));
        config.validate().unwrap();
    }
}
