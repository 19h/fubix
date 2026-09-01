//! Assembling a working client from the command line.

use std::path::PathBuf;
use std::sync::Arc;
use std::{fmt, ops};

use fubix_client::shelf::Shelf;
use fubix_client::transport::{HttpConfig, HttpTransport, Transport};
use fubix_client::{
    ClientError, FileMutationJournal, LocalStore, MutationJournal, MutationPhase, ShelfProfile,
};
use fubix_proto::capability::Capability;
use fubix_proto::ids::DropScope;
use fubix_proto::keys::{PersistenceLevel, PersonaKeys, RecoveryKey, RootKeys};
use fubix_proto::time::Timestamp;
use zeroize::Zeroizing;

use crate::error::{CliError, Result};
use crate::keyfile;
use crate::render::Style;

/// Everything a command needs.
pub(crate) struct Context {
    /// The connection to the service.
    pub session: fubix_client::Session,
    /// The service origin, for rendering links.
    pub origin: String,
    /// Terminal styling.
    pub style: Style,
    /// The Recovery Key, when one is available.
    recovery: Option<RecoveryKey>,
    /// Which Shelf profile is in force.
    profile: ShelfProfile,
    /// One cross-process writer lease spanning the complete command.
    journal: Option<Arc<FileMutationJournal>>,
}

impl Context {
    /// Builds a context from the global options.
    pub(crate) fn open(options: &Options) -> Result<Self> {
        let mut config = HttpConfig::new(&options.origin);
        if let Some(proxy) = &options.socks {
            config = config.through_socks(proxy);
        }
        let transport: Arc<dyn Transport> = Arc::new(HttpTransport::new(&config)?);
        let session = fubix_client::Session::new(transport);

        let recovery = load_recovery_key(options)?;
        let profile = if recovery.is_some() {
            if options.local_only {
                ShelfProfile::LocalOnly
            } else {
                ShelfProfile::Recoverable
            }
        } else {
            ShelfProfile::Ephemeral
        };

        let state_path = options
            .state
            .clone()
            .unwrap_or_else(keyfile::default_state_path);
        let journal = recovery.as_ref().map(|recovery| {
            let roots = recovery.roots();
            let key = PersistenceLevel::RootEnabled.state_key(&roots.device_root);
            FileMutationJournal::new(state_path.clone(), key, profile, Some(roots)).map(Arc::new)
        });
        let journal = journal.transpose()?;

        Ok(Self {
            session,
            origin: options.origin.trim_end_matches('/').to_owned(),
            style: if options.plain {
                Style::plain()
            } else {
                Style::detect()
            },
            recovery,
            profile,
            journal,
        })
    }

    /// The current time.
    pub(crate) fn now(&self) -> Timestamp {
        self.session.now()
    }

    /// The Shelf profile in force.
    pub(crate) const fn profile(&self) -> ShelfProfile {
        self.profile
    }

    /// The algorithm suite this client negotiates.
    ///
    /// Fixed rather than negotiated per Drop: a suite is an authenticated field,
    /// and a client that silently varied it would make a downgrade look ordinary.
    pub(crate) const SUITE: fubix_proto::suite::Suite = fubix_proto::suite::Suite::Classical;

    /// The Recovery Key, or an error explaining how to supply one.
    pub(crate) fn recovery_key(&self) -> Result<&RecoveryKey> {
        self.recovery.as_ref().ok_or(CliError::NoRecoveryKey)
    }

    /// The root key set.
    pub(crate) fn roots(&self) -> Result<RootKeys> {
        Ok(self.recovery_key()?.roots())
    }

    /// The Persona for one Drop.
    ///
    /// Derived from the root and the Drop's scope nonce (§12), so a recovered
    /// Shelf reproduces the same signing identity — and therefore the same Sigil —
    /// that collaborators already recognise. Without a Recovery Key there is no
    /// continuity to reproduce, and a fresh Persona is generated.
    pub(crate) fn persona(&self, scope: DropScope) -> Result<PersonaKeys> {
        match &self.recovery {
            Some(recovery) => Ok(recovery.roots().persona(scope)),
            None => PersonaKeys::generate().map_err(CliError::from),
        }
    }

    /// Opens encrypted local state.
    pub(crate) fn local(&self) -> Result<LocalStore> {
        self.journal
            .as_ref()
            .ok_or(CliError::NoRecoveryKey)?
            .local_store()
            .map_err(CliError::from)
    }

    /// Journal installed on every mutating Drop before it can issue CAS.
    pub(crate) fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>> {
        if self.profile == ShelfProfile::Ephemeral {
            return Err(CliError::Usage(
                "protocol v10 requires durable local state before mutation; initialise a Recovery Key first"
                    .into(),
            ));
        }
        let journal = Arc::clone(self.journal.as_ref().ok_or(CliError::NoRecoveryKey)?);
        Ok(journal)
    }

    /// Loads the Shelf, creating an empty one if none is stored.
    ///
    /// Fails closed: state that is present and does not decrypt is an error, and
    /// the caller is told how to inspect it rather than having it replaced
    /// (§6.2.19).
    pub(crate) fn load_shelf(&self, local: &mut LocalStore) -> Result<Shelf> {
        if let Some(shelf) = local.load_shelf(self.profile, Some(self.recovery_key()?.roots()))? {
            return Ok(shelf);
        }
        Ok(match self.profile {
            ShelfProfile::LocalOnly => Shelf::local_only(self.recovery_key()?),
            ShelfProfile::Recoverable => Shelf::recoverable(self.recovery_key()?),
            // Ephemeral, and any profile a later build adds: record nothing
            // rather than record it under the wrong rules.
            _ => Shelf::ephemeral(),
        })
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
}

/// Resolves a Recovery Key from the options, the environment, or the key file.
fn load_recovery_key(options: &Options) -> Result<Option<RecoveryKey>> {
    if let Some(text) = &options.recovery_key {
        return fubix_proto::recovery::decode(text)
            .map(Some)
            .map_err(CliError::from);
    }
    if let Ok(text) = std::env::var("FUBIX_RECOVERY_KEY") {
        let text = Zeroizing::new(text);
        return fubix_proto::recovery::decode(&text)
            .map(Some)
            .map_err(CliError::from);
    }
    let path = options
        .key_file
        .clone()
        .unwrap_or_else(keyfile::default_path);
    if path.exists() {
        return keyfile::read(&path, options.passphrase.as_deref()).map(Some);
    }
    Ok(None)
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
    /// Service origin, such as `https://drop.example`.
    #[arg(
        long,
        global = true,
        env = "FUBIX_ORIGIN",
        default_value = "http://127.0.0.1:8788"
    )]
    pub origin: String,

    /// Route through a SOCKS proxy, such as `socks5h://127.0.0.1:9050` for Tor.
    ///
    /// Required for a `.onion` origin, and the only way this client will use one.
    #[arg(long, global = true, env = "FUBIX_SOCKS")]
    pub socks: Option<String>,

    /// A Recovery Key, in full.
    ///
    /// Visible in the process table and in shell history. Prefer the key file or
    /// `FUBIX_RECOVERY_KEY`.
    #[arg(long, global = true, value_name = "KEY")]
    pub recovery_key: Option<SecretText>,

    /// Path to the key file.
    #[arg(long, global = true, value_name = "PATH")]
    pub key_file: Option<PathBuf>,

    /// Passphrase for a wrapped key file. Prompted for when omitted.
    #[arg(long, global = true, value_name = "PHRASE")]
    pub passphrase: Option<SecretText>,

    /// Path to encrypted local state.
    #[arg(long, global = true, value_name = "PATH")]
    pub state: Option<PathBuf>,

    /// Keep the Shelf on this device only; publish no catalog.
    #[arg(long, global = true)]
    pub local_only: bool,

    /// Disable colour and styling.
    #[arg(long, global = true)]
    pub plain: bool,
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
             `fubix shelf rescue` before starting a new Shelf."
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
