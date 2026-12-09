//! Assembling a working client from the command line.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fmt, ops};

use fubix_client::shelf::Shelf;
use fubix_client::transport::{HttpConfig, HttpTransport, Transport};
use fubix_client::{
    ClientError, FileMutationJournal, LocalStore, MutationJournal, MutationPhase,
    ReadOnlyLocalStore, ShelfProfile,
};
use fubix_proto::capability::Capability;
use fubix_proto::ids::DropScope;
use fubix_proto::keys::{PersistenceLevel, PersonaKeys, RecoveryKey, RootKeys};
use fubix_proto::suite::Suite;
use fubix_proto::time::Timestamp;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::{CliError, Result};
use crate::keyfile;
use crate::render::Style;

/// Default service origin when neither flags, environment, nor config file specify one.
pub(crate) const DEFAULT_ORIGIN: &str = "http://127.0.0.1:8788";

/// Maximum bytes read when loading a link or token from a file or stdin.
const MAX_LINK_FILE_BYTES: u64 = 16 * 1024;

/// Out-of-band operator endpoint and Ed25519 pin.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WitnessEndpoint {
    pub url: String,
    pub pubkey: String,
}

/// Optional user configuration loaded from `~/.config/fubix/config.toml` or `--config`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliConfigFile {
    #[serde(default)]
    pub witnesses: Vec<WitnessEndpoint>,
    pub origin: Option<String>,
    pub socks: Option<String>,
    pub local_only: Option<bool>,
    pub timeout_secs: Option<u64>,
    pub ca_cert: Option<PathBuf>,
    pub suite: Option<String>,
    pub key_file: Option<PathBuf>,
    pub state: Option<PathBuf>,
}

impl CliConfigFile {
    fn witness_policy(&self) -> Result<Option<fubix_proto::witness::WitnessPolicy>> {
        if !self.witnesses.is_empty() && self.witnesses.len() != 2 {
            return Err(CliError::Usage(
                "configure two independent witnesses".into(),
            ));
        }
        let mut pins = Vec::new();
        for endpoint in &self.witnesses {
            let bytes = data_encoding::HEXLOWER_PERMISSIVE
                .decode(endpoint.pubkey.as_bytes())
                .map_err(|_| CliError::Usage("invalid witness public key hex".into()))?;
            let key = fubix_proto::VerifyingKey::from_bytes(
                &bytes
                    .try_into()
                    .map_err(|_| CliError::Usage("invalid witness key length".into()))?,
            )
            .map_err(|_| CliError::Usage("invalid witness public key".into()))?;
            pins.push(key);
        }
        Ok(if pins.is_empty() {
            None
        } else {
            Some(
                fubix_proto::witness::WitnessPolicy::hardened(pins, 2).map_err(|_| {
                    CliError::Usage("configure at least two distinct witness pins".into())
                })?,
            )
        })
    }

    pub(crate) fn load(explicit: Option<&Path>) -> Result<Self> {
        let path = match explicit {
            Some(path) => {
                let text = std::fs::read_to_string(path)?;
                return toml::from_str(&text)
                    .map_err(|error| CliError::Usage(format!("invalid config file: {error}")));
            }
            None => keyfile::default_config_path(),
        };
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        toml::from_str(&text).map_err(|error| {
            CliError::Usage(format!("invalid config file {}: {error}", path.display()))
        })
    }
}

/// Algorithm suite selection for new Drops and Invitations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum SuiteArg {
    /// X25519 / Ed25519 / XChaCha20-Poly1305 / BLAKE3.
    Classical,
    /// Post-quantum hybrid X-Wing (ML-KEM-768 + X25519) for HPKE Grants.
    Hybrid,
}

impl From<SuiteArg> for Suite {
    fn from(value: SuiteArg) -> Self {
        match value {
            SuiteArg::Classical => Self::Classical,
            SuiteArg::Hybrid => Self::Hybrid,
        }
    }
}

/// Everything a command needs.
pub(crate) struct Context {
    pub(crate) witnesses: Vec<WitnessEndpoint>,
    pub(crate) witness_policy: Option<fubix_proto::witness::WitnessPolicy>,
    /// The connection to the service.
    pub session: fubix_client::Session,
    /// The service origin, for rendering links.
    pub origin: String,
    /// Terminal styling.
    pub style: Style,
    /// Machine-readable JSON output mode.
    pub json: bool,
    /// Configured algorithm suite.
    pub suite: Suite,
    /// Path to the key file.
    pub key_file_path: PathBuf,
    /// Path to encrypted local state.
    state_path: PathBuf,
    /// Configured SOCKS5h proxy, if any (reused for auxiliary witness queries).
    socks: Option<String>,
    /// Configured request timeout.
    timeout: core::time::Duration,
    /// Optional custom PEM CA bundle (reused for auxiliary witness queries).
    ca_cert_pem: Option<Vec<u8>>,
    /// The Recovery Key, when one is available.
    recovery: Option<RecoveryKey>,
    /// Which Shelf profile is in force.
    profile: ShelfProfile,
    /// One cross-process writer lease spanning the complete command, acquired lazily
    /// when a command opens writable local state.
    journal: std::sync::Mutex<Option<Arc<FileMutationJournal>>>,
}

impl Context {
    /// Builds a context from the global options.
    pub(crate) fn open(options: &Options) -> Result<Self> {
        let cfg = CliConfigFile::load(options.config.as_deref())?;

        let witness_policy = cfg.witness_policy()?;
        let origin = options
            .origin
            .clone()
            .or(cfg.origin)
            .unwrap_or_else(|| DEFAULT_ORIGIN.to_owned());
        let socks = options.socks.clone().or(cfg.socks);
        let local_only = options.local_only || cfg.local_only.unwrap_or(false);
        let ca_cert_path = options.ca_cert.clone().or(cfg.ca_cert);

        let timeout = if let Some(raw) = &options.timeout {
            crate::duration::parse(raw)
                .map_err(|()| CliError::Usage(format!("`{raw}` is not a valid timeout duration")))?
        } else if let Some(secs) = cfg.timeout_secs {
            core::time::Duration::from_secs(secs.max(1))
        } else {
            core::time::Duration::from_secs(30)
        };

        let suite = if let Some(arg) = options.suite {
            arg.into()
        } else if let Some(raw) = cfg.suite.as_deref() {
            match raw.to_ascii_lowercase().as_str() {
                "classical" => Suite::Classical,
                "hybrid" => Suite::Hybrid,
                other => {
                    return Err(CliError::Usage(format!(
                        "unknown suite `{other}` in config file (expected `classical` or `hybrid`)"
                    )));
                }
            }
        } else {
            Suite::Classical
        };

        let ca_cert_pem = match &ca_cert_path {
            Some(ca_path) => Some(std::fs::read(ca_path)?),
            None => None,
        };
        let mut config = HttpConfig::new(&origin)
            .with_timeout(timeout)
            .with_read_timeout(timeout);
        if let Some(proxy) = &socks {
            config = config.through_socks(proxy);
        }
        if let Some(pem) = &ca_cert_pem {
            config = config.with_ca_cert_pem(pem.clone());
        }
        let transport: Arc<dyn Transport> = Arc::new(HttpTransport::new(&config)?);
        let normalized_origin = transport.origin().to_owned();
        let session = fubix_client::Session::new(transport);

        let key_file_path = options
            .key_file
            .clone()
            .or(cfg.key_file)
            .unwrap_or_else(keyfile::default_path);
        let state_path = options
            .state
            .clone()
            .or(cfg.state)
            .unwrap_or_else(keyfile::default_state_path);

        let recovery = load_recovery_key(options, &key_file_path)?;
        let profile = if recovery.is_some() {
            if local_only {
                ShelfProfile::LocalOnly
            } else {
                ShelfProfile::Recoverable
            }
        } else {
            ShelfProfile::Ephemeral
        };

        let mut context = Self {
            witnesses: cfg.witnesses,
            witness_policy,
            session,
            origin: normalized_origin,
            style: if options.plain || options.json {
                Style::plain()
            } else {
                Style::detect()
            },
            json: options.json,
            suite,
            key_file_path,
            state_path,
            socks,
            timeout,
            ca_cert_pem,
            recovery,
            profile,
            journal: std::sync::Mutex::new(None),
        };
        context.configure_witness_transports()?;
        Ok(context)
    }

    fn configure_witness_transports(&mut self) -> Result<()> {
        if let Some(policy) = &self.witness_policy {
            for pin in policy.pinned() {
                let key = data_encoding::HEXLOWER.encode(&pin.to_bytes());
                let operator = self
                    .witnesses
                    .iter()
                    .find(|operator| operator.pubkey.eq_ignore_ascii_case(&key))
                    .ok_or_else(|| CliError::Usage("missing witness endpoint".into()))?;
                self.session.add_witness_endpoint(
                    *pin,
                    Arc::new(self.http_transport_for(&operator.url)?),
                    fubix_proto::witness::RANGE_ENDPOINT.into(),
                );
            }
        }
        Ok(())
    }

    /// Builds an [`HttpTransport`] for an independent origin (e.g. a witness
    /// daemon) reusing the active proxy, timeout, and CA certificate settings.
    pub(crate) fn http_transport_for(&self, origin: &str) -> Result<HttpTransport> {
        let mut config = HttpConfig::new(origin)
            .with_timeout(self.timeout)
            .with_read_timeout(self.timeout);
        if let Some(proxy) = &self.socks {
            config = config.through_socks(proxy);
        }
        if let Some(pem) = &self.ca_cert_pem {
            config = config.with_ca_cert_pem(pem.clone());
        }
        Ok(HttpTransport::new(&config)?)
    }

    /// The current time.
    pub(crate) fn now(&self) -> Timestamp {
        self.session.now()
    }

    /// The Shelf profile in force.
    pub(crate) const fn profile(&self) -> ShelfProfile {
        self.profile
    }

    /// The Recovery Key, or an error explaining how to supply one.
    pub(crate) fn recovery_key(&self) -> Result<&RecoveryKey> {
        self.recovery.as_ref().ok_or(CliError::NoRecoveryKey)
    }

    /// The root key set.
    pub(crate) fn roots(&self) -> Result<RootKeys> {
        Ok(self.recovery_key()?.roots())
    }

    /// The local state encryption key derived from the Recovery Key.
    pub(crate) fn state_key(&self) -> Result<fubix_proto::crypto::SymmetricKey> {
        let roots = self.roots()?;
        Ok(PersistenceLevel::RootEnabled.state_key(&roots.device_root))
    }

    /// The Persona for one Drop.
    pub(crate) fn persona(&self, scope: DropScope) -> Result<PersonaKeys> {
        match &self.recovery {
            Some(recovery) => Ok(recovery.roots().persona(scope)),
            None => PersonaKeys::generate().map_err(CliError::from),
        }
    }

    fn ensure_journal(&self) -> Result<Arc<FileMutationJournal>> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| CliError::from(ClientError::LocalState("journal lock poisoned".into())))?;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let recovery = self.recovery_key()?;
        let roots = recovery.roots();
        let key = PersistenceLevel::RootEnabled.state_key(&roots.device_root);
        let created = Arc::new(FileMutationJournal::new(
            self.state_path.clone(),
            key,
            self.profile,
            Some(roots),
        )?);
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    /// Opens encrypted local state (acquiring the exclusive writer lease once per command).
    pub(crate) fn local(&self) -> Result<LocalStore> {
        self.ensure_journal()?.local_store().map_err(CliError::from)
    }

    /// Opens encrypted local state read-only without taking the writer lease.
    /// Returns `Ok(None)` if the database file does not exist yet.
    pub(crate) fn local_readonly(&self) -> Result<Option<ReadOnlyLocalStore>> {
        let key = self.state_key()?;
        ReadOnlyLocalStore::open_existing(&self.state_path, key).map_err(CliError::from)
    }

    /// Loads the Shelf read-only (no exclusive writer lock needed) when possible.
    pub(crate) fn load_shelf_readonly(&self) -> Result<Shelf> {
        if let Some(ro) = self.local_readonly()?
            && let Some(shelf) = ro.load_shelf(self.profile, Some(self.recovery_key()?.roots()))?
        {
            return Ok(shelf);
        }
        self.empty_shelf()
    }

    /// Journal installed on every mutating Drop before it can issue CAS.
    pub(crate) fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>> {
        if self.profile == ShelfProfile::Ephemeral {
            return Err(CliError::Usage(
                "protocol v10 requires durable local state before mutation; initialise a Recovery Key first"
                    .into(),
            ));
        }
        let journal = self.ensure_journal()?;
        Ok(journal)
    }

    fn empty_shelf(&self) -> Result<Shelf> {
        Ok(match self.profile {
            ShelfProfile::LocalOnly => Shelf::local_only(self.recovery_key()?),
            ShelfProfile::Recoverable => Shelf::recoverable(self.recovery_key()?),
            _ => Shelf::ephemeral(),
        })
    }

    /// Loads the Shelf, creating an empty one if none is stored.
    pub(crate) fn load_shelf(&self, local: &mut LocalStore) -> Result<Shelf> {
        if let Some(shelf) = local.load_shelf(self.profile, Some(self.recovery_key()?.roots()))? {
            return Ok(shelf);
        }
        self.empty_shelf()
    }

    /// Saves the Shelf locally and, in the recoverable profile, publishes it.
    pub(crate) async fn save_shelf(&self, local: &mut LocalStore, shelf: &mut Shelf) -> Result<()> {
        local.save_shelf(shelf)?;
        if self.profile == ShelfProfile::Recoverable {
            shelf.publish(&self.session).await?;
            // Persist the post-publish dirty journal. If publishing failed, the
            // pre-publish save above intentionally leaves every exact slot queued.
            local.save_shelf(shelf)?;
        }
        Ok(())
    }

    /// Completes every already locally anchored mutation only after recoverable
    /// catalog publication has also completed.
    pub(crate) async fn finish_mutations(&self) -> Result<()> {
        let mut local = self.local()?;
        let pending = local.pending_mutations()?;
        let completed: Vec<_> = pending
            .iter()
            .filter(|mutation| mutation.phase == MutationPhase::LocallyAnchored)
            .map(|mutation| mutation.request_nonce)
            .collect();
        if completed.is_empty() {
            return Err(CliError::from(ClientError::LocalState(
                "mutation returned without a durable successor anchor".into(),
            )));
        }
        let mut shelf = self.load_shelf(&mut local)?;
        self.save_shelf(&mut local, &mut shelf).await?;
        for nonce in completed {
            local.complete_mutation(nonce)?;
        }
        Ok(())
    }

    /// Resolves a Drop capability from:
    /// 1. `--link-file <path>` (if given),
    /// 2. `@<scope-prefix>` looked up in the local Shelf (never putting secret links on argv),
    /// 3. `-` read from standard input,
    /// 4. a direct link string argument, or
    /// 5. `FUBIX_LINK` environment variable.
    pub(crate) fn resolve_capability(
        &self,
        link_arg: Option<&str>,
        link_file: Option<&Path>,
    ) -> Result<Capability> {
        if let Some(path) = link_file {
            let text = read_secret_text_file(path)?;
            return capability(&text);
        }
        if let Some(raw) = link_arg {
            let trimmed = raw.trim();
            if trimmed == "-" {
                let text = read_secret_text_stdin()?;
                return capability(&text);
            }
            if let Some(prefix) = trimmed.strip_prefix('@') {
                return self.resolve_shelf_capability(prefix);
            }
            return capability(trimmed);
        }
        if let Ok(env_link) = std::env::var("FUBIX_LINK") {
            let text = Zeroizing::new(env_link);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if let Some(prefix) = trimmed.strip_prefix('@') {
                    return self.resolve_shelf_capability(prefix);
                }
                return capability(trimmed);
            }
        }
        Err(CliError::Usage(
            "provide a fubix link, `@<scope-prefix>` from your Shelf, `--link-file <path>`, or `FUBIX_LINK`"
                .into(),
        ))
    }

    /// Resolves an unambiguous `@<scope-prefix>` entry from the local Shelf.
    pub(crate) fn resolve_shelf_capability(&self, prefix: &str) -> Result<Capability> {
        let needle = prefix.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Err(CliError::Usage(
                "provide a scope prefix after `@`, as shown by `fubix shelf list`".into(),
            ));
        }
        let shelf = self.load_shelf_readonly()?;
        let matches: Vec<_> = shelf
            .entries()
            .filter(|entry| {
                let full = entry.scope.to_base32().to_ascii_lowercase();
                let short = entry.scope.short().to_ascii_lowercase();
                full.starts_with(&needle) || short.starts_with(&needle)
            })
            .collect();
        match matches.as_slice() {
            [entry] => {
                let authority = entry.best_authority().ok_or_else(|| {
                    CliError::Usage("that Shelf entry holds no usable capability".into())
                })?;
                capability(&authority.capability)
            }
            [] => Err(CliError::Usage(format!(
                "no Drop in the local Shelf matches `{prefix}`"
            ))),
            many => Err(CliError::Usage(format!(
                "`{prefix}` matches {} Drops in the local Shelf; give more characters",
                many.len()
            ))),
        }
    }
}

/// Resolves a passphrase from `--passphrase`, `--passphrase-file`, `--passphrase-fd`,
/// or `FUBIX_PASSPHRASE` (returning `Ok(None)` if interactive prompting is needed).
pub(crate) fn resolve_passphrase(options: &Options) -> Result<Option<Zeroizing<String>>> {
    if let Some(phrase) = &options.passphrase {
        return Ok(Some(Zeroizing::new((**phrase).to_owned())));
    }
    if let Some(path) = &options.passphrase_file {
        return keyfile::read_passphrase_file(path).map(Some);
    }
    #[cfg(unix)]
    if let Some(fd) = options.passphrase_fd {
        return keyfile::read_passphrase_fd(fd).map(Some);
    }
    if let Ok(env_phrase) = std::env::var("FUBIX_PASSPHRASE") {
        return Ok(Some(Zeroizing::new(env_phrase)));
    }
    Ok(None)
}

/// Resolves a Recovery Key from options, environment, or the key file.
fn load_recovery_key(options: &Options, key_file_path: &Path) -> Result<Option<RecoveryKey>> {
    if let Some(text) = &options.recovery_key {
        return fubix_proto::recovery::decode(text)
            .map(Some)
            .map_err(CliError::from);
    }
    if let Ok(text) = std::env::var("FUBIX_RECOVERY_KEY") {
        let text = Zeroizing::new(text);
        if !text.trim().is_empty() {
            return fubix_proto::recovery::decode(&text)
                .map(Some)
                .map_err(CliError::from);
        }
    }
    if key_file_path.exists() {
        let passphrase = resolve_passphrase(options)?;
        return keyfile::read(key_file_path, passphrase.as_deref().map(String::as_str)).map(Some);
    }
    Ok(None)
}

pub(crate) fn read_secret_text_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(MAX_LINK_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LINK_FILE_BYTES {
        return Err(CliError::Usage("input file exceeds 16 KiB limit".into()));
    }
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| CliError::Usage("input file is not valid UTF-8".into()))?,
    );
    Ok(Zeroizing::new(text.trim().to_owned()))
}

pub(crate) fn read_secret_text_stdin() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(MAX_LINK_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LINK_FILE_BYTES {
        return Err(CliError::Usage(
            "standard input exceeds 16 KiB limit".into(),
        ));
    }
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| CliError::Usage("standard input is not valid UTF-8".into()))?,
    );
    Ok(Zeroizing::new(text.trim().to_owned()))
}

/// In-process command-line secret storage that is redacted in diagnostics and
/// zeroized on drop. Arguments can still be visible in the OS process table.
#[derive(Clone)]
pub(crate) struct SecretText(Zeroizing<String>);

impl core::str::FromStr for SecretText {
    type Err = core::convert::Infallible;

    fn from_str(value: &str) -> core::result::Result<Self, Self::Err> {
        Ok(Self(Zeroizing::new(value.to_owned())))
    }
}

impl ops::Deref for SecretText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretText(redacted)")
    }
}

/// Global options shared by every command.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct Options {
    /// Path to an optional TOML configuration file (defaults to `~/.config/fubix/config.toml`).
    #[arg(long, global = true, env = "FUBIX_CONFIG", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Service origin, such as `https://drop.example`.
    #[arg(long, global = true, env = "FUBIX_ORIGIN")]
    pub origin: Option<String>,

    /// Route through a `socks5h://` proxy, such as `socks5h://127.0.0.1:9050` for Tor.
    ///
    /// Required for a `.onion` origin, and the only way this client will use one.
    #[arg(long, global = true, env = "FUBIX_SOCKS")]
    pub socks: Option<String>,

    /// Whole-request network timeout, such as `30s` or `2m`.
    #[arg(long, global = true, env = "FUBIX_TIMEOUT", value_name = "DURATION")]
    pub timeout: Option<String>,

    /// Path to an extra PEM-encoded root CA certificate for private TLS deployments.
    #[arg(long, global = true, env = "FUBIX_CA_CERT", value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Algorithm suite for new Drops and Invitations (`classical` or `hybrid`).
    #[arg(long, global = true, value_enum)]
    pub suite: Option<SuiteArg>,

    /// A Recovery Key, in full.
    ///
    /// Visible in the process table and in shell history. Prefer the key file or
    /// `FUBIX_RECOVERY_KEY`.
    #[arg(long, global = true, value_name = "KEY")]
    pub recovery_key: Option<SecretText>,

    /// Path to the key file.
    #[arg(long, global = true, value_name = "PATH")]
    pub key_file: Option<PathBuf>,

    /// Passphrase for a wrapped key file. Prefer `--passphrase-file`, `--passphrase-fd`,
    /// `FUBIX_PASSPHRASE`, or interactive prompting so the passphrase is not in argv.
    #[arg(long, global = true, value_name = "PHRASE")]
    pub passphrase: Option<SecretText>,

    /// Read the key-file passphrase from a regular file (first line, trailing newline trimmed).
    #[arg(
        long,
        global = true,
        env = "FUBIX_PASSPHRASE_FILE",
        value_name = "PATH"
    )]
    pub passphrase_file: Option<PathBuf>,

    /// Read the key-file passphrase from an open file descriptor (Unix only).
    #[cfg(unix)]
    #[arg(long, global = true, value_name = "FD")]
    pub passphrase_fd: Option<i32>,

    /// Read the Drop capability link from a file instead of passing it on the command line.
    #[arg(long, global = true, value_name = "PATH")]
    pub link_file: Option<PathBuf>,

    /// Path to encrypted local state.
    #[arg(long, global = true, value_name = "PATH")]
    pub state: Option<PathBuf>,

    /// Keep the Shelf on this device only; publish no catalog.
    #[arg(long, global = true)]
    pub local_only: bool,

    /// Disable colour and styling.
    #[arg(long, global = true)]
    pub plain: bool,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    pub json: bool,
}

/// Parses a capability from a link or a Shelf entry.
pub(crate) fn capability(text: &str) -> Result<Capability> {
    Capability::parse(text).map_err(CliError::from)
}

/// Turns a client error into something a person can act on.
pub(crate) fn explain(error: &ClientError) -> String {
    match error {
        ClientError::Unavailable => {
            "That Drop is not available. It may never have existed, it may have expired, it may \
             have been removed, or this link may not carry the authority for it — the service \
             does not distinguish these, and neither can this client."
                .to_owned()
        }
        ClientError::Conflict => {
            "Someone else changed this Drop first. Nothing was lost; run the command again to \
             build on their version."
                .to_owned()
        }
        ClientError::Tampered => {
            "The service returned something other than what was asked for. Nothing has been \
             trusted. This is what a substituted or corrupted object looks like."
                .to_owned()
        }
        ClientError::IncompleteHistory => {
            "The Head authenticated, but a revision or visibility record it references was not \
             returned. The partial history has been rejected rather than presented as complete."
                .to_owned()
        }
        ClientError::IncompleteRecovery { failed } => format!(
            "Shelf recovery stopped with {failed} indeterminate probe(s). No partial Shelf was \
             accepted; retry when the service is healthy."
        ),
        ClientError::ShelfCorrupt => {
            "Local state is present and does not decrypt. It has not been touched. Export it with \
             `fubix shelf rescue <file>` before clearing with `fubix shelf discard-corrupt --yes`."
                .to_owned()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_secrets_are_redacted_from_debug_output() {
        let secret: SecretText = "do-not-print-this".parse().unwrap();
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "SecretText(redacted)");
        assert!(!rendered.contains("do-not-print-this"));
    }
}
