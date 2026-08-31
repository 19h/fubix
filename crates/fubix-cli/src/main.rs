//! `fubix` — the command-line client.
//!
//! This is the native profile of §19.2. It is not served afresh by the service it
//! talks to. The repository supplies deterministic signed-release and downgrade
//! verification tooling, but a binary remains explicitly unverified until an
//! out-of-band trust root has authenticated its complete release manifest.
//!
//! The interface follows the constraints §11 of the requirements report places on
//! *any* fubix interface, not only a graphical one:
//!
//! * the Recovery Key appears behind an unskippable loss-is-permanent gate;
//! * `share` distinguishes a link that carries the key from one that does not,
//!   and states the residual risk at the moment of copying;
//! * `hide` and `purge` are separate commands with different consequences, and
//!   each says what it does not do;
//! * removal is `remove`, described as removal *from the service*, never as an
//!   unqualified delete;
//! * `status` is always available and never reduces to one word.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod app;
mod envelope;
mod error;
mod keyfile;
mod render;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use fubix_client::drop::DropOptions;
use fubix_client::grants::{Delegate, OfferTerms};
use fubix_client::shelf::Shelf;
use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
use fubix_client::{Drop, ShelfProfile};
use fubix_proto::crypto::Digest;
use fubix_proto::ids::{GrantId, InvitationId};
use fubix_proto::keys::RecoveryKey;
use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile, MediaKind};
use fubix_proto::recovery;
use fubix_proto::rights::Rights;
use fubix_proto::sigil::Sigil;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use zeroize::Zeroizing;

use app::{Context, Options};
use error::{CliError, Result};

#[derive(Debug, Parser)]
#[command(
    name = "fubix",
    version,
    about = "Encrypted Drops. No account or server-mediated reset; Recovery Key required.",
    long_about = None,
    max_term_width = 96
)]
struct Cli {
    #[command(flatten)]
    options: Options,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a Recovery Key and store it on this device.
    Init {
        /// Store the root in plaintext; unsafe and intended only for controlled automation.
        #[arg(long)]
        unsafe_plaintext: bool,
        /// Overwrite an existing key file.
        #[arg(long)]
        force: bool,
    },
    /// Show, split, or reassemble a Recovery Key.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Create a Drop.
    New {
        /// Files to include. Reads standard input when none are given.
        files: Vec<PathBuf>,
        /// A local title. Never leaves this device unencrypted.
        #[arg(long)]
        title: Option<String>,
        /// How long the Drop should live, such as `7d` or `12h`. At most 180 days.
        #[arg(long, default_value = "30d")]
        ttl: String,
        /// Name to give content read from standard input.
        #[arg(long, default_value = "paste.txt")]
        name: String,
        /// How edits are attributed.
        #[arg(long, value_enum, default_value_t = Attribution::Audit)]
        attribution: Attribution,
    },
    /// Read a Drop.
    Open {
        /// A fubix link.
        link: String,
        /// Print only this file.
        #[arg(long)]
        file: Option<String>,
    },
    /// Replace a Drop's content with a new revision.
    Edit {
        /// A fubix link carrying edit authority.
        link: String,
        /// Files to include. Reads standard input when none are given.
        files: Vec<PathBuf>,
        /// Name to give content read from standard input.
        #[arg(long, default_value = "paste.txt")]
        name: String,
    },
    /// Show the revision timeline.
    History {
        /// A fubix link.
        link: String,
    },
    /// Hide a revision from ordinary listings. Cosmetic; the ciphertext remains.
    Hide {
        /// A fubix link carrying hide authority.
        link: String,
        /// A revision hash, or a unique prefix of one.
        revision: String,
        /// Who the revision is hidden from.
        #[arg(long, value_enum, default_value_t = HideFrom::Everyone)]
        from: HideFrom,
    },
    /// Restore a hidden revision.
    Restore {
        /// A fubix link carrying hide authority.
        link: String,
        /// A revision hash, or a unique prefix of one.
        revision: String,
    },
    /// Merge concurrent branches into one revision.
    Merge {
        /// A fubix link carrying merge authority.
        link: String,
    },
    /// Rotate the content key, so later Grants cannot reach earlier revisions.
    Rotate {
        /// A fubix link carrying rotate authority.
        link: String,
    },
    /// Change how long a Drop lives, within its immutable maximum.
    Expiry {
        /// A fubix link carrying expiry authority.
        link: String,
        /// The new lifetime from now, such as `7d`.
        ttl: String,
    },
    /// Remove revision ciphertext from the service, keeping the Drop.
    Purge {
        /// A fubix link carrying purge authority.
        link: String,
        /// Confirm; this cannot be undone.
        #[arg(long)]
        yes: bool,
    },
    /// Remove a Drop and its history from the service.
    Remove {
        /// A fubix link carrying delete authority.
        link: String,
        /// Confirm; this cannot be undone.
        #[arg(long)]
        yes: bool,
    },
    /// Print a link at a chosen authority level.
    Share {
        /// A fubix link.
        link: String,
        /// How much authority the printed link should carry.
        #[arg(long, value_enum, default_value_t = ShareTier::Read)]
        tier: ShareTier,
    },
    /// Show what is and is not protected about this Drop.
    Status {
        /// A fubix link.
        link: String,
    },
    /// Show the Sigil this device writes under for a Drop.
    Sigil {
        /// A fubix link.
        link: String,
    },
    /// Work with the collection of Drops on this device.
    Shelf {
        #[command(subcommand)]
        action: ShelfAction,
    },
    /// Create an invitation to be granted access to someone else's Drop.
    Invite {
        /// What to ask for.
        #[arg(long, value_enum, default_value_t = GrantRights::Read)]
        rights: GrantRights,
        /// How long the invitation stays usable.
        #[arg(long, default_value = "1d")]
        ttl: String,
        /// A note shown to whoever grants it.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Offer a Grant against a Drop, in answer to an invitation.
    Grant {
        /// A fubix link carrying delegate authority.
        link: String,
        /// An invitation token.
        invitation: String,
        /// What to grant.
        #[arg(long, value_enum, default_value_t = GrantRights::Read)]
        rights: GrantRights,
        /// How long the Grant stays valid.
        #[arg(long, default_value = "30d")]
        ttl: String,
    },
    /// Accept a Grant offer, producing a link you can use.
    Countersign {
        /// A grant-offer token.
        offer: String,
    },
    /// Revoke a Grant. Stops future writes; retracts nothing already read.
    Revoke {
        /// A fubix link carrying revoke authority.
        link: String,
        /// The Grant identifier, as shown by `fubix status`.
        grant: String,
    },
}

#[derive(Debug, Subcommand)]
enum KeyAction {
    /// Print the Recovery Key for this device.
    Show,
    /// Split the Recovery Key into shares for offline trustees.
    Split {
        /// How many shares are needed to reassemble it.
        #[arg(long)]
        threshold: u8,
        /// How many shares to produce.
        #[arg(long)]
        shares: u8,
    },
    /// Reassemble a Recovery Key from shares.
    Combine {
        /// Share tokens.
        shares: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ShelfAction {
    /// List the Drops this device knows about.
    List,
    /// Rebuild the Shelf from the Recovery Key alone.
    Recover,
    /// Forget Drops that can no longer exist.
    Prune,
    /// Show operations that did not finish, and what they left behind.
    Journal,
    /// Write out local state that will not decrypt, before discarding it.
    Rescue {
        /// Where to write it.
        out: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Attribution {
    /// Per-Drop signatures. Transferable, permanent evidence of authorship.
    Audit,
    /// A shared tag proving only that some reader produced the edit.
    GroupAmbiguous,
    /// No authorship claim at all.
    Unattributed,
}

impl From<Attribution> for AttributionMode {
    fn from(value: Attribution) -> Self {
        match value {
            Attribution::Audit => Self::Audit,
            Attribution::GroupAmbiguous => Self::GroupAmbiguous,
            Attribution::Unattributed => Self::Unattributed,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum HideFrom {
    /// Hidden everywhere, including for editors.
    Everyone,
    /// Hidden for read-only viewers; editors still see that it exists.
    Readers,
}

impl From<HideFrom> for Audience {
    fn from(value: HideFrom) -> Self {
        match value {
            HideFrom::Everyone => Self::Everyone,
            HideFrom::Readers => Self::Readers,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShareTier {
    /// Decrypt only.
    Read,
    /// Everything, including delegation and removal.
    Control,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GrantRights {
    /// Decrypt only.
    Read,
    /// Decrypt, append, edit, merge, and hide.
    Edit,
}

impl From<GrantRights> for Rights {
    fn from(value: GrantRights) -> Self {
        match value {
            GrantRights::Read => Self::READER,
            GrantRights::Edit => Self::EDITOR,
        }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(CliError::Client(error)) => {
            eprintln!("{}", app::explain(&error));
            std::process::ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // `init`, `key combine`, and `countersign` are the only commands that make
    // sense before a service is configured, so they are handled before a context
    // is built.
    if let Command::Init {
        unsafe_plaintext,
        force,
    } = cli.command
    {
        return init(&cli.options, unsafe_plaintext, force);
    }
    if let Command::Key {
        action: KeyAction::Combine { ref shares },
    } = cli.command
    {
        return key_combine(shares, render::Style::detect());
    }

    let context = Context::open(&cli.options)?;
    match cli.command {
        Command::Init { .. } => unreachable!("handled above"),
        Command::Key { action } => key(&context, action),
        Command::New {
            files,
            title,
            ttl,
            name,
            attribution,
        } => new(&context, &files, title, &ttl, &name, attribution.into()).await,
        Command::Open { link, file } => open(&context, &link, file.as_deref()).await,
        Command::Edit { link, files, name } => edit(&context, &link, &files, &name).await,
        Command::History { link } => history(&context, &link).await,
        Command::Hide {
            link,
            revision,
            from,
        } => visibility(&context, &link, &revision, true, from.into()).await,
        Command::Restore { link, revision } => {
            visibility(&context, &link, &revision, false, Audience::Everyone).await
        }
        Command::Merge { link } => merge(&context, &link).await,
        Command::Rotate { link } => rotate(&context, &link).await,
        Command::Expiry { link, ttl } => expiry(&context, &link, &ttl).await,
        Command::Purge { link, yes } => purge(&context, &link, yes).await,
        Command::Remove { link, yes } => remove(&context, &link, yes).await,
        Command::Share { link, tier } => share(&context, &link, tier).await,
        Command::Status { link } => status(&context, &link).await,
        Command::Sigil { link } => sigil(&context, &link),
        Command::Shelf { action } => shelf(&context, action).await,
        Command::Invite { rights, ttl, note } => invite(&context, rights.into(), &ttl, &note),
        Command::Grant {
            link,
            invitation,
            rights,
            ttl,
        } => grant(&context, &link, &invitation, rights.into(), &ttl).await,
        Command::Countersign { offer } => countersign(&context, &offer),
        Command::Revoke { link, grant } => revoke(&context, &link, &grant).await,
    }
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

fn init(options: &Options, unsafe_plaintext: bool, force: bool) -> Result<()> {
    let path = options
        .key_file
        .clone()
        .unwrap_or_else(keyfile::default_path);
    if path.exists() && !force {
        return Err(CliError::NotConfirmed(
            "a key file already exists here; pass --force to replace it, and be certain, because \
             the Drops reachable from the existing key become unreachable",
        ));
    }

    if path.exists() {
        let wrapped = keyfile::is_wrapped(&path).unwrap_or(false);
        eprintln!(
            "Replacing an existing{} key file at {}.",
            if wrapped { " passphrase-wrapped" } else { "" },
            path.display()
        );
    }

    let key = RecoveryKey::generate()?;
    let passphrase = if unsafe_plaintext {
        None
    } else {
        let first = Zeroizing::new(rpassword::prompt_password("Passphrase for the key file: ")?);
        let second = Zeroizing::new(rpassword::prompt_password("Again: ")?);
        if first != second {
            return Err(CliError::Usage("those passphrases do not match".into()));
        }
        Some(first)
    };
    keyfile::write(&path, &key, passphrase.as_deref().map(String::as_str))?;

    let style = if options.plain {
        render::Style::plain()
    } else {
        render::Style::detect()
    };
    print!("{}", render::recovery_key(&key, style));
    println!();
    println!("Stored at {}", path.display());
    if unsafe_plaintext {
        println!(
            "{}",
            style.warn(
                "UNSAFE: the Recovery Key was stored in plaintext. Anyone who can read the file \
                 controls every Drop reachable from it."
            )
        );
    }
    Ok(())
}

fn key(context: &Context, action: KeyAction) -> Result<()> {
    match action {
        KeyAction::Show => {
            print!(
                "{}",
                render::recovery_key(context.recovery_key()?, context.style)
            );
            Ok(())
        }
        KeyAction::Split { threshold, shares } => {
            let parts = recovery::split(context.recovery_key()?, threshold, shares)?;
            println!(
                "{}",
                context.style.strong(&format!(
                    "{shares} shares; any {threshold} reassemble the Recovery Key"
                ))
            );
            println!();
            for (index, share) in parts.iter().enumerate() {
                println!("  {}  {}", index + 1, context.style.accent(&share.encode()));
            }
            println!();
            println!(
                "{}",
                context.style.warn(
                    "Any group of trustees who together hold the threshold can read every Drop \
                     you have. Fewer than the threshold learn nothing at all."
                )
            );
            Ok(())
        }
        KeyAction::Combine { shares } => key_combine(&shares, context.style),
    }
}

fn key_combine(shares: &[String], style: render::Style) -> Result<()> {
    let parsed = shares
        .iter()
        .map(|text| recovery::Share::decode(text))
        .collect::<core::result::Result<Vec<_>, _>>()?;
    let key = recovery::combine(&parsed)?;
    print!("{}", render::recovery_key(&key, style));
    println!();
    println!(
        "{}",
        style.dim(
            "If this is not the key you expected, you did not have enough shares: Shamir \
             reconstruction from too few produces an unrelated value rather than an error."
        )
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Drops
// ---------------------------------------------------------------------------

async fn new(
    context: &Context,
    files: &[PathBuf],
    title: Option<String>,
    ttl: &str,
    stdin_name: &str,
    attribution: AttributionMode,
) -> Result<()> {
    let document = read_document(files, title, stdin_name).await?;
    let lifetime = parse_ttl(ttl)?;
    let secrets = fubix_proto::keys::DropSecrets::generate()?;
    let scope = secrets.scope;
    let persona = context.persona(scope)?;

    let options = DropOptions {
        attribution,
        lifetime,
        ..DropOptions::default()
    };

    // Local state is opened exactly once. The store takes an exclusive file
    // lock, so a second handle in the same process fails — and a failure that is
    // merely logged would silently drop the Shelf entry, which is precisely the
    // orphan the journal exists to prevent.
    let mut local = match context.profile() {
        ShelfProfile::Ephemeral => None,
        _ => Some(context.local()?),
    };

    // §6.2.29: record the intent before the first write, so an interruption
    // leaves something the user can still reach rather than an invisible orphan.
    let mut entry = match &local {
        Some(store) => Some(store.begin("create drop", context.now())?),
        None => None,
    };

    let drop = Drop::create(&context.session, secrets, persona, &document, options).await?;
    let capability = drop.capability().clone();

    if let (Some(store), Some(entry)) = (&local, &mut entry) {
        entry.capability = Some(capability.to_fragment());
        store.advance(entry, fubix_client::Phase::HeadWritten)?;
    }

    if let Some(store) = &mut local {
        let mut shelf = context.load_shelf(store)?;
        shelf.record(
            &capability,
            drop.head(),
            drop.head_manifest()?,
            context.now(),
        )?;
        shelf.annotate(scope, document.title.clone(), Vec::new());
        context.save_shelf(store, &mut shelf).await?;
        if let Some(entry) = &entry {
            store.complete(entry)?;
        }
    }

    print!(
        "{}",
        render::share(&capability, &context.origin, context.style)
    );
    println!();
    println!(
        "{}",
        context.style.dim(&format!(
            "expires in {} at the latest; the 180-day maximum was fixed when it was created",
            render::humanize(drop.head().expiry.saturating_since(context.now()))
        ))
    );
    Ok(())
}

async fn open(context: &Context, link: &str, file: Option<&str>) -> Result<()> {
    let drop = open_drop(context, link).await?;
    let document = drop.document()?;
    match file {
        Some(name) => {
            let found = document
                .files
                .iter()
                .find(|entry| entry.name == name)
                .ok_or_else(|| CliError::Usage(format!("this Drop has no file named `{name}`")))?;
            print!("{}", String::from_utf8_lossy(&found.content));
        }
        None => {
            for (index, entry) in document.files.iter().enumerate() {
                if document.files.len() > 1 {
                    if index > 0 {
                        println!();
                    }
                    println!(
                        "{}",
                        context.style.strong(&format!("--- {} ---", entry.name))
                    );
                }
                print!("{}", String::from_utf8_lossy(&entry.content));
            }
        }
    }
    if drop.is_forked() {
        eprintln!();
        eprintln!(
            "{}",
            context.style.warn(
                "This Drop has more than one current version: two editors wrote at once and \
                 neither was discarded. Run `fubix merge` to combine them."
            )
        );
    }
    Ok(())
}

async fn edit(context: &Context, link: &str, files: &[PathBuf], stdin_name: &str) -> Result<()> {
    let mut drop = open_drop(context, link).await?;
    let existing = drop.document().ok();
    let document = read_document(
        files,
        existing.and_then(|document| document.title),
        stdin_name,
    )
    .await?;
    let hash = drop.edit(&document).await?;
    println!(
        "{}  {}",
        context
            .style
            .accent(&hash.to_hex().chars().take(10).collect::<String>()),
        context
            .style
            .dim(&format!("generation {}", drop.head().generation))
    );
    Ok(())
}

async fn history(context: &Context, link: &str) -> Result<()> {
    let drop = open_drop(context, link).await?;
    print!(
        "{}",
        render::history(&drop.history(), context.now(), context.style)
    );
    Ok(())
}

async fn visibility(
    context: &Context,
    link: &str,
    revision: &str,
    hide: bool,
    audience: Audience,
) -> Result<()> {
    let mut drop = open_drop(context, link).await?;
    let target = resolve_revision(&drop, revision)?;
    if hide {
        drop.hide(target, audience).await?;
        println!(
            "{}",
            context.style.warn(
                "Hidden from ordinary listings. The ciphertext is still on the service and \
                 anyone with the key can still read it — `fubix purge` is the command that \
                 removes bytes."
            )
        );
    } else {
        drop.restore(target).await?;
        println!("Restored.");
    }
    Ok(())
}

async fn merge(context: &Context, link: &str) -> Result<()> {
    let mut drop = open_drop(context, link).await?;
    if !drop.is_forked() {
        println!("Nothing to merge: this Drop has one current version.");
        return Ok(());
    }
    let hash = drop.merge().await?;
    println!(
        "{}  {}",
        context
            .style
            .accent(&hash.to_hex().chars().take(10).collect::<String>()),
        context.style.dim("merged; every branch's version was kept")
    );
    Ok(())
}

async fn rotate(context: &Context, link: &str) -> Result<()> {
    let mut drop = open_drop(context, link).await?;
    let epoch = drop.rotate().await?;
    println!("Rotated to content epoch {epoch}.");
    println!(
        "{}",
        context.style.dim(
            "Grants issued from now on reach only this epoch and later ones. Anyone who already \
             read an earlier revision still has what they read."
        )
    );
    Ok(())
}

async fn expiry(context: &Context, link: &str, ttl: &str) -> Result<()> {
    let mut drop = open_drop(context, link).await?;
    let requested = context.now().saturating_add(parse_ttl(ttl)?);
    let granted = drop.set_expiry(requested).await?;
    println!(
        "Expires in {}.",
        render::humanize(granted.saturating_since(context.now()))
    );
    if granted < requested {
        println!(
            "{}",
            context.style.dim(
                "Clamped to the maximum fixed when this Drop was created; editing never extends it."
            )
        );
    }
    Ok(())
}

async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
    if !yes {
        return Err(CliError::NotConfirmed(
            "this removes every revision's ciphertext from the service and cannot be undone; \
             pass --yes",
        ));
    }
    let mut drop = open_drop(context, link).await?;
    drop.purge_history().await?;
    println!("Revision ciphertext removed from the service.");
    println!("{}", context.style.dim(residual_removal_statement()));
    Ok(())
}

async fn remove(context: &Context, link: &str, yes: bool) -> Result<()> {
    if !yes {
        return Err(CliError::NotConfirmed(
            "this removes the Drop and its history from the service and cannot be undone; \
             pass --yes",
        ));
    }
    let mut drop = open_drop(context, link).await?;
    let scope = drop.capability().scope;
    drop.delete().await?;

    if context.profile() != ShelfProfile::Ephemeral {
        let mut local = context.local()?;
        let mut shelf = context.load_shelf(&mut local)?;
        shelf.forget(scope);
        context.save_shelf(&local, &mut shelf).await?;
    }

    println!("Removed from the service.");
    println!("{}", context.style.dim(residual_removal_statement()));
    Ok(())
}

const fn residual_removal_statement() -> &'static str {
    "This removes bytes from this service. It does not reach anything a reader already \
     downloaded, screenshotted, or copied, and it cannot reach backups the operator may still \
     hold. The address stays reserved until the original 180-day boundary."
}

async fn share(context: &Context, link: &str, tier: ShareTier) -> Result<()> {
    let capability = app::capability(link)?;
    let derived = match tier {
        ShareTier::Read => {
            let drop = open_drop(context, link).await?;
            drop.capability().to_read_only(drop.head().key_epoch)?
        }
        ShareTier::Control => {
            // An editor key cannot be relabelled as control. Scoped edit access
            // is issued only through the countersigned Grant workflow.
            capability.require(Rights::CONTROLLER)?;
            capability
        }
    };
    print!(
        "{}",
        render::share(&derived, &context.origin, context.style)
    );
    Ok(())
}

async fn status(context: &Context, link: &str) -> Result<()> {
    let drop = open_drop(context, link).await?;
    // A cryptographically valid receipt is not enough to claim an independent
    // witness deployment. This client has a local checkpoint but no configured
    // out-of-band witness operator/pin.
    let witness = WitnessState::LocalCheckpoint {
        generation: drop.head().generation,
        observed_at: context.now(),
    };
    let state = SecurityState::of(
        drop.capability(),
        drop.head(),
        context.session.network_profile(),
        context.profile(),
        ClientIntegrity::NativeUnverified,
        witness,
    );
    print!("{}", render::security(&state, context.style));

    if !drop.head().grants.is_empty() {
        println!();
        println!("{}", context.style.strong("grants"));
        for record in &drop.head().grants {
            println!(
                "  {}  {}  {}",
                context.style.dim(&record.grant_id.short()),
                context
                    .style
                    .accent(&format!("{:<24}", record.rights.to_string())),
                if record.revoked {
                    context.style.warn("revoked")
                } else {
                    String::new()
                }
            );
        }
    }
    Ok(())
}

fn sigil(context: &Context, link: &str) -> Result<()> {
    let capability = app::capability(link)?;
    let persona = context.persona(capability.scope)?;
    print!(
        "{}",
        render::sigil(&Sigil::from_persona(persona.public()), context.style)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Shelf
// ---------------------------------------------------------------------------

async fn shelf(context: &Context, action: ShelfAction) -> Result<()> {
    match action {
        ShelfAction::List => {
            let mut local = context.local()?;
            let shelf = context.load_shelf(&mut local)?;
            print!("{}", render::shelf(&shelf, context.now(), context.style));
            Ok(())
        }
        ShelfAction::Recover => {
            let recovery = context.recovery_key()?;
            eprintln!(
                "{}",
                context.style.dim(&format!(
                    "Probing {} candidate slots. A service watching this scan can group the \
                     lookups it makes; that is the cost of a recoverable Shelf.",
                    Shelf::recovery_scan_size()
                ))
            );
            let report = Shelf::recover(&context.session, recovery, context.now()).await?;
            let mut recovered = report.into_complete()?;
            let local = context.local()?;
            context.save_shelf(&local, &mut recovered).await?;
            print!(
                "{}",
                render::shelf(&recovered, context.now(), context.style)
            );
            Ok(())
        }
        ShelfAction::Prune => {
            let mut local = context.local()?;
            let mut shelf = context.load_shelf(&mut local)?;
            let removed = shelf.prune(context.now());
            context.save_shelf(&local, &mut shelf).await?;
            println!("Forgot {removed} Drop(s) that can no longer exist.");
            Ok(())
        }
        ShelfAction::Journal => {
            let local = context.local()?;
            let pending = local.pending()?;
            if pending.is_empty() {
                println!("Nothing unfinished.");
                return Ok(());
            }
            for entry in pending {
                println!(
                    "{}  {}",
                    context.style.strong(&entry.operation),
                    context.style.dim(entry.phase.recovery())
                );
                if let Some(link) = entry.capability {
                    println!(
                        "  {}",
                        context.style.accent(&format!("{}/#{link}", context.origin))
                    );
                }
            }
            Ok(())
        }
        ShelfAction::Rescue { out } => {
            let local = context.local()?;
            let bytes = local
                .unreadable_shelf()?
                .ok_or_else(|| CliError::Usage("there is no stored Shelf to rescue".into()))?;
            std::fs::write(&out, bytes)?;
            println!("Wrote the stored ciphertext to {}.", out.display());
            println!(
                "{}",
                context.style.dim(
                    "Nothing was discarded. If you recover the key that opens it, this file can \
                     still be read."
                )
            );
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

fn invite(context: &Context, rights: Rights, ttl: &str, note: &str) -> Result<()> {
    let roots = context.roots()?;
    let invitation_id = InvitationId::random()?;
    let delegate = Delegate::invite(
        &roots.device_root,
        invitation_id,
        Context::SUITE,
        rights,
        context.now().saturating_add(parse_ttl(ttl)?),
        note,
    );

    println!("{}", context.style.strong("Invitation"));
    println!();
    println!(
        "  {}",
        context.style.accent(&envelope::encode(
            envelope::INVITATION,
            &delegate.invitation
        ))
    );
    println!();
    println!(
        "  fingerprint  {}",
        context.style.accent(&delegate.fingerprint().label())
    );
    println!();
    println!(
        "{}",
        context.style.dim(
            "Send this to whoever will grant you access, and read the fingerprint to them out of \
             band. An invitation is not secret, but a substituted one receives the Grant instead \
             of you."
        )
    );
    Ok(())
}

async fn grant(
    context: &Context,
    link: &str,
    invitation: &str,
    rights: Rights,
    ttl: &str,
) -> Result<()> {
    let invitation: fubix_proto::objects::Invitation =
        envelope::decode(envelope::INVITATION, invitation)?;
    let drop = open_drop(context, link).await?;

    let terms = OfferTerms {
        rights,
        valid_from: Timestamp::EPOCH,
        valid_until: context.now().saturating_add(parse_ttl(ttl)?),
        max_delegation_depth: 0,
        epochs: vec![drop.head().key_epoch],
    };
    let grant_id = GrantId::random()?;
    let (offer, signature) = drop.offer_grant(&invitation, &terms, grant_id)?;
    let signed = envelope::SignedOffer { offer, signature };

    println!("{}", context.style.strong("Grant offer"));
    println!();
    println!(
        "  {}",
        context
            .style
            .accent(&envelope::encode(envelope::OFFER, &signed))
    );
    println!();
    println!(
        "{}",
        context.style.dim(
            "It is not in force until they countersign it and you install the result with \
             `fubix countersign`'s output."
        )
    );
    Ok(())
}

fn countersign(context: &Context, offer: &str) -> Result<()> {
    let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
    let roots = context.roots()?;
    let invitation = signed.offer.invitation.clone();
    let delegate = Delegate::invite(
        &roots.device_root,
        invitation.invitation_id,
        signed.offer.version.suite,
        invitation.requested_rights,
        invitation.expiry,
        invitation.note,
    );

    // The Persona is per-Drop, so it can only be derived once the offer's scope
    // is known (§12).
    let scope = delegate.inspect(&signed.offer)?.scope;
    let persona = context.persona(scope)?;

    let (grant, capability) = delegate.countersign(
        signed.offer,
        signed.signature,
        Rights::CONTROLLER,
        context.now(),
        &persona,
    )?;

    println!("{}", context.style.strong("Countersigned"));
    println!();
    print!(
        "{}",
        render::share(&capability, &context.origin, context.style)
    );
    println!();
    println!("Send this back so the grantor can install it:");
    println!();
    println!(
        "  {}",
        context
            .style
            .accent(&envelope::encode(envelope::GRANT, &grant))
    );
    Ok(())
}

async fn revoke(context: &Context, link: &str, grant: &str) -> Result<()> {
    let grant_id = GrantId::from_base32(grant)
        .ok_or_else(|| CliError::Usage("that is not a grant identifier".into()))?;
    let mut drop = open_drop(context, link).await?;
    drop.revoke_grant(grant_id).await?;
    println!("Revoked.");
    println!(
        "{}",
        context.style.warn(
            "This stops future writes and future delegation. It does not retract anything they \
             have already read, and it does not deny them content they already hold a key for — \
             run `fubix rotate` to deny them future content."
        )
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn open_drop<'a>(context: &'a Context, link: &str) -> Result<Drop<'a>> {
    let capability = app::capability(link)?;
    let persona = context.persona(capability.scope)?;
    if context.profile() == ShelfProfile::Ephemeral {
        return Drop::open(&context.session, capability, persona)
            .await
            .map_err(CliError::from);
    }

    let mut local = context.local()?;
    let mut shelf = context.load_shelf(&mut local)?;
    let checkpoint = shelf
        .get(capability.scope)
        .and_then(|entry| entry.checkpoint.clone());
    let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
        .await
        .map_err(CliError::from)?;
    // The old checkpoint was enforced before `open_checked` traversed history;
    // record and persist the new one before exposing the Drop to the command.
    shelf.record(
        drop.capability(),
        drop.head(),
        drop.head_manifest()?,
        context.now(),
    )?;
    local.save_shelf(&shelf)?;
    Ok(drop)
}

fn resolve_revision(drop: &Drop<'_>, prefix: &str) -> Result<Digest> {
    let needle = prefix.trim().to_lowercase();
    let matches: Vec<Digest> = drop
        .history()
        .iter()
        .map(|view| view.hash)
        .filter(|hash| hash.to_hex().starts_with(&needle))
        .collect();
    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(CliError::Usage(format!(
            "no revision in this Drop starts with `{prefix}`"
        ))),
        _ => Err(CliError::Usage(format!(
            "`{prefix}` matches {} revisions; give more characters",
            matches.len()
        ))),
    }
}

async fn read_document(
    files: &[PathBuf],
    title: Option<String>,
    stdin_name: &str,
) -> Result<Document> {
    let mut document = Document {
        title,
        files: Vec::new(),
    };
    if files.is_empty() {
        use tokio::io::AsyncReadExt as _;
        let mut content = Vec::new();
        tokio::io::stdin().read_to_end(&mut content).await?;
        document.files.push(DocumentFile {
            name: stdin_name.to_owned(),
            kind: media_kind(stdin_name),
            content,
        });
    } else {
        for path in files {
            let content = tokio::fs::read(path).await?;
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("file")
                .to_owned();
            document.files.push(DocumentFile {
                kind: media_kind(&name),
                name,
                content,
            });
        }
    }
    document.validate()?;
    Ok(document)
}

/// The media kind for a file name.
///
/// An allowlist of extensions this client is willing to render inline; anything
/// else is treated as opaque bytes and is never rendered in a way that could
/// execute (§19.3).
fn media_kind(name: &str) -> MediaKind {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_lowercase());
    match extension.as_deref() {
        Some("md" | "markdown") => MediaKind::Markdown,
        Some("txt" | "text" | "log") | None => MediaKind::PlainText,
        Some(
            language @ ("rs" | "py" | "js" | "ts" | "go" | "c" | "h" | "cpp" | "java" | "rb" | "sh"
            | "sql" | "toml" | "yaml" | "yml" | "json" | "html" | "css"),
        ) => MediaKind::Code {
            language: language.to_owned(),
        },
        Some(other) => MediaKind::Binary {
            media_type: format!("application/x-{other}"),
        },
    }
}

/// Parses a lifetime, refusing anything the protocol cannot honour.
fn parse_ttl(text: &str) -> Result<Duration> {
    let parsed = humantime::parse_duration(text).map_err(|_| {
        CliError::Usage(format!("`{text}` is not a duration, such as `7d` or `12h`"))
    })?;
    let seconds = parsed.as_secs();
    if seconds == 0 {
        return Err(CliError::Usage(
            "a lifetime of zero is not a lifetime".into(),
        ));
    }
    let duration = Duration::from_secs(seconds);
    if duration.exceeds_max_lifetime() {
        return Err(CliError::Usage(format!(
            "the protocol maximum is {}; a Drop cannot live longer whatever is asked for",
            render::humanize(MAX_LIFETIME)
        )));
    }
    Ok(duration)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_tree_is_well_formed() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }

    #[test]
    fn lifetimes_are_bounded_by_the_protocol_maximum() {
        assert_eq!(parse_ttl("7d").unwrap(), Duration::from_days(7));
        assert_eq!(parse_ttl("180d").unwrap(), MAX_LIFETIME);
        assert!(parse_ttl("181d").is_err());
        assert!(parse_ttl("0s").is_err());
        assert!(parse_ttl("soon").is_err());
    }

    #[test]
    fn media_kinds_never_default_to_something_renderable() {
        assert_eq!(media_kind("notes.md"), MediaKind::Markdown);
        assert_eq!(media_kind("paste.txt"), MediaKind::PlainText);
        assert_eq!(
            media_kind("main.rs"),
            MediaKind::Code {
                language: "rs".into()
            }
        );
        assert!(!media_kind("payload.exe").is_renderable());
        assert!(!media_kind("archive.zip").is_renderable());
    }

    /// The interface must never present removal as an unqualified delete.
    #[test]
    fn removal_is_described_as_removal_from_the_service() {
        let statement = residual_removal_statement();
        assert!(statement.contains("this service"));
        assert!(statement.contains("does not reach"));
        assert!(statement.contains("backups"));
    }

    #[test]
    fn share_tiers_map_to_capability_tiers() {
        assert_eq!(Rights::from(GrantRights::Read), Rights::READER);
        assert_eq!(Rights::from(GrantRights::Edit), Rights::EDITOR);
        assert_eq!(
            AttributionMode::from(Attribution::Audit),
            AttributionMode::Audit
        );
        assert_eq!(Audience::from(HideFrom::Readers), Audience::Readers);
    }
}
