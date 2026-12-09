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
//! * `hide` states that it is cosmetic, while `purge` performs atomic
//!   content-history compaction retaining the current document;
//! * removal is `remove`, described as removal *from the service*, never as an
//!   unqualified delete;
//! * `status` is always available and never reduces to one word.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod app;
mod duration;
mod envelope;
mod error;
mod keyfile;
mod render;

use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use fubix_client::drop::DropOptions;
use fubix_client::grants::{Delegate, OfferTerms};
use fubix_client::shelf::Shelf;
use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
use fubix_client::{Drop, ShelfProfile};
use fubix_proto::capability::Capability;
use fubix_proto::crypto::Digest;
use fubix_proto::ids::{GrantId, InvitationId};
use fubix_proto::keys::RecoveryKey;
use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile, MediaKind};
use fubix_proto::recovery;
use fubix_proto::rights::Rights;
use fubix_proto::sigil::Sigil;
use fubix_proto::suite::Version;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
use serde_json::json;
use zeroize::Zeroizing;

use app::{Context, Options, SecretText};
use error::{CliError, Result};

#[derive(Debug, Parser)]
#[command(
    name = "fubix",
    version,
    about = "Encrypted Drops. No account or server-mediated reset; Recovery Key required.\nLicensed under GNU AGPL-3.0-or-later.",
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
    /// Generate or import a Recovery Key and store it on this device.
    Init {
        /// Import an existing Recovery Key (from --recovery-key, FUBIX_RECOVERY_KEY, or prompt).
        #[arg(long)]
        import: bool,
        /// Store the root in plaintext; unsafe and intended only for controlled automation.
        #[arg(long)]
        unsafe_plaintext: bool,
        /// Explicitly allow an empty wrapping passphrase (disables offline brute-force cost).
        #[arg(long)]
        allow_empty_passphrase: bool,
        /// Overwrite an existing key file.
        #[arg(long)]
        force: bool,
    },
    /// Show, rewrap, split, or reassemble a Recovery Key.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Create a Drop.
    New {
        /// Files to include. Reads standard input when none are given.
        files: Vec<PathBuf>,
        /// A local title (at most 256 bytes). Never leaves this device unencrypted.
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
        /// A fubix link, `@<scope-prefix>` from your Shelf, or `-` for stdin.
        link: Option<String>,
        /// Print or write only this file.
        #[arg(long)]
        file: Option<String>,
        /// Read a specific historical revision hash (or unique prefix).
        #[arg(long)]
        revision: Option<String>,
        /// Write exact raw bytes of the selected (or single) file to PATH.
        #[arg(long, value_name = "PATH", conflicts_with = "extract")]
        output: Option<PathBuf>,
        /// Extract every file in the Drop as exact raw bytes into DIR.
        #[arg(long, value_name = "DIR", conflicts_with = "output")]
        extract: Option<PathBuf>,
        /// Overwrite existing files when using --output or --extract.
        #[arg(long)]
        force: bool,
        /// Write exact raw bytes to stdout without UTF-8 lossy decoding or ANSI sanitization.
        #[arg(long)]
        raw: bool,
    },
    /// Replace a Drop's content with a new revision.
    Edit {
        /// A fubix link (or `@<scope-prefix>`) carrying edit authority.
        link: String,
        /// Files to include. Reads standard input when none are given.
        files: Vec<PathBuf>,
        /// Name to give content read from standard input.
        #[arg(long, default_value = "paste.txt")]
        name: String,
    },
    /// Show the revision timeline.
    History {
        /// A fubix link or `@<scope-prefix>`.
        link: Option<String>,
    },
    /// Hide a revision from ordinary listings. Cosmetic; the ciphertext remains.
    Hide {
        /// A fubix link (or `@<scope-prefix>`) carrying hide authority.
        link: String,
        /// A revision hash, or a unique prefix of one.
        revision: String,
        /// Who the revision is hidden from.
        #[arg(long, value_enum, default_value_t = HideFrom::Everyone)]
        from: HideFrom,
    },
    /// Restore a hidden revision.
    Restore {
        /// A fubix link (or `@<scope-prefix>`) carrying hide authority.
        link: String,
        /// A revision hash, or a unique prefix of one.
        revision: String,
    },
    /// Merge concurrent branches into one revision.
    Merge {
        /// A fubix link or `@<scope-prefix>` carrying merge authority.
        link: Option<String>,
    },
    /// Rotate the content key, so later Grants cannot reach earlier revisions.
    Rotate {
        /// A fubix link or `@<scope-prefix>` carrying rotate authority.
        link: Option<String>,
    },
    /// Change how long a Drop lives, within its immutable maximum.
    Expiry {
        /// A fubix link (or `@<scope-prefix>`) carrying expiry authority.
        link: String,
        /// The new lifetime from now, such as `7d`.
        ttl: String,
    },
    /// Atomically compact content history, retaining the current document snapshot.
    Purge {
        /// A fubix controller link or `@<scope-prefix>`.
        link: Option<String>,
        /// Confirm; this cannot be undone.
        #[arg(long)]
        yes: bool,
    },
    /// Remove a Drop and its history from the service.
    Remove {
        /// A fubix link or `@<scope-prefix>` carrying delete authority.
        link: Option<String>,
        /// Confirm; this cannot be undone.
        #[arg(long)]
        yes: bool,
    },
    /// Controller repair: replace damaged history with a new quarantined snapshot.
    Repair {
        /// A fubix controller link or `@<scope-prefix>`.
        link: String,
        /// Files for the replacement snapshot. Reads standard input when none are given.
        files: Vec<PathBuf>,
        /// Optional title for the replacement snapshot.
        #[arg(long)]
        title: Option<String>,
        /// Name to give content read from standard input.
        #[arg(long, default_value = "paste.txt")]
        name: String,
        /// Acknowledge destructive unanchored recovery (provides no rollback safety).
        #[arg(long)]
        unanchored_destructive: bool,
        /// Confirm; this quarantines prior history and cannot be undone.
        #[arg(long)]
        yes: bool,
    },
    /// Controller historical import: record a fresh parentless snapshot in the current lineage.
    HistoricalImport {
        /// A fubix controller link or `@<scope-prefix>`.
        link: String,
        /// Files for the imported snapshot. Reads standard input when none are given.
        files: Vec<PathBuf>,
        /// Optional title for the imported snapshot.
        #[arg(long)]
        title: Option<String>,
        /// Name to give content read from standard input.
        #[arg(long, default_value = "paste.txt")]
        name: String,
        /// Confirm the historical import.
        #[arg(long)]
        yes: bool,
    },
    /// Print a link at a chosen authority level.
    Share {
        /// A fubix link or `@<scope-prefix>`.
        link: Option<String>,
        /// How much authority the printed link should carry.
        #[arg(long, value_enum, default_value_t = ShareTier::Read)]
        tier: ShareTier,
    },
    /// Show what is and is not protected about this Drop.
    Status {
        /// A fubix link or `@<scope-prefix>`.
        link: Option<String>,
    },
    /// Show the Sigil this device writes under for a Drop.
    Sigil {
        /// A fubix link or `@<scope-prefix>`.
        link: Option<String>,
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
        /// Also request delegation authority so the resulting Grant may sub-delegate.
        #[arg(long)]
        can_delegate: bool,
        /// How long the invitation stays usable.
        #[arg(long, default_value = "1d")]
        ttl: String,
        /// A note shown to whoever grants it.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Offer or install a Grant.
    Grant {
        #[command(subcommand)]
        action: GrantAction,
    },
    /// Accept a Grant offer, producing a link you can use.
    Countersign {
        /// A grant-offer token (or `-` to read from stdin).
        offer: Option<String>,
        /// Read the grant-offer token from a file instead of argv.
        #[arg(long, value_name = "PATH")]
        offer_file: Option<PathBuf>,
        /// The grantor's installed parent Grant token, when countersigning a nested sub-grant.
        #[arg(long)]
        parent: Option<SecretText>,
        /// Read the parent Grant token from a file instead of argv.
        #[arg(long, value_name = "PATH")]
        parent_file: Option<PathBuf>,
    },
    /// Revoke a Grant. Stops future writes; retracts nothing already read.
    Revoke {
        /// A fubix link (or `@<scope-prefix>`) carrying revoke authority.
        link: String,
        /// The Grant identifier (full Base32 or unique prefix), as shown by `fubix status`.
        grant: String,
    },
    /// Query, submit to, and verify independent Merkle consistency witnesses.
    Witness {
        #[command(subcommand)]
        action: WitnessAction,
    },
}

#[derive(Debug, Subcommand)]
enum WitnessAction {
    /// Record a quorum of independently pinned receipts for the current Head.
    Sync {
        /// Drop capability link or local Shelf reference.
        link: Option<String>,
    },
    /// Fetch and cryptographically verify the latest SignedTreeHead from a witness.
    Sth {
        /// Witness origin URL (e.g. `https://witness.example`).
        #[arg(long)]
        url: String,
        /// Expected hex-encoded Ed25519 verifying key to pin against.
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Submit a Drop's current Head manifest commitment to an independent witness.
    Submit {
        /// Witness origin URL (e.g. `https://witness.example`).
        #[arg(long)]
        url: String,
        /// A fubix link (or `@<scope-prefix>`). Defaults to `--link-file` or `FUBIX_LINK`.
        link: Option<String>,
        /// Optional pinned witness Ed25519 verifying key (hex) to verify against.
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional prior tree size pinned by this client for consistency chaining.
        #[arg(long, requires = "prior_head")]
        prior_size: Option<u64>,
        /// Canonical signed tree head (hex) retained from a previous verified observation.
        #[arg(long, requires = "pubkey")]
        prior_head: Option<String>,
    },
    /// Verify RFC 9162 append-only consistency between an earlier pinned root and current head.
    Verify {
        /// Witness origin URL (e.g. `https://witness.example`).
        #[arg(long)]
        url: String,
        /// Pinned witness Ed25519 verifying key (64 hex characters).
        #[arg(long)]
        pubkey: String,
        /// Earlier pinned tree size.
        #[arg(long)]
        old_size: u64,
        /// Earlier pinned Merkle root (64 hex characters).
        #[arg(long)]
        old_root: String,
    },
}

#[derive(Debug, Subcommand)]
enum GrantAction {
    /// Offer a Grant in answer to an Invitation.
    Offer {
        /// A fubix link (or `@<scope-prefix>`) carrying delegate authority.
        link: String,
        /// An invitation token (or `-` to read from stdin).
        invitation: String,
        /// What to grant.
        #[arg(long, value_enum, default_value_t = GrantRights::Read)]
        rights: GrantRights,
        /// Include delegation authority so the recipient can issue sub-grants.
        #[arg(long)]
        can_delegate: bool,
        /// How long the Grant stays valid.
        #[arg(long, default_value = "30d")]
        ttl: String,
        /// Further delegation levels the recipient may issue (0-8).
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=8))]
        depth: u8,
        /// This grantor's installed countersigned Grant, for nested delegation.
        #[arg(long)]
        parent: Option<SecretText>,
        /// Read the parent Grant token from a file instead of argv.
        #[arg(long, value_name = "PATH")]
        parent_file: Option<PathBuf>,
        /// Maximum immutable objects attributable to this Grant.
        #[arg(long, default_value_t = 512)]
        max_objects: u32,
        /// Maximum immutable ciphertext bytes attributable to this Grant.
        #[arg(long, default_value_t = 33_554_432)]
        max_bytes: u64,
        /// Confirm after verifying the invitation's out-of-band fingerprint.
        #[arg(long)]
        yes: bool,
    },
    /// Verify and install a completed countersigned Grant.
    Install {
        /// A control link (or `@<scope-prefix>`) for the Drop named by the Grant.
        link: String,
        /// The completed countersigned Grant token (or `-` to read from stdin).
        grant: SecretText,
        /// The installed immediate-parent Grant, when installing a nested Grant.
        #[arg(long)]
        parent: Option<SecretText>,
        /// Read the parent Grant token from a file instead of argv.
        #[arg(long, value_name = "PATH")]
        parent_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum KeyAction {
    /// Print the Recovery Key for this device.
    Show,
    /// Change the wrapping passphrase on the key file (or rewrap a plaintext key file).
    Rewrap {
        /// Read the new passphrase from a file instead of prompting.
        #[arg(long, value_name = "PATH")]
        new_passphrase_file: Option<PathBuf>,
        /// Store the key in plaintext instead of passphrase-wrapping it (unsafe).
        #[arg(long)]
        unsafe_plaintext: bool,
        /// Explicitly allow an empty wrapping passphrase.
        #[arg(long)]
        allow_empty_passphrase: bool,
    },
    /// Split the Recovery Key into shares for offline trustees.
    Split {
        /// How many shares are needed to reassemble it.
        #[arg(long)]
        threshold: u8,
        /// How many shares to produce.
        #[arg(long)]
        shares: u8,
    },
    /// Reassemble a Recovery Key from shares (pass tokens or omit to read one per line from stdin).
    Combine {
        /// Share tokens. When omitted, reads one share per line from standard input.
        shares: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ShelfAction {
    /// List the Drops this device knows about.
    List,
    /// Show details (and optionally the capability link) for one Drop in the local Shelf.
    Show {
        /// Scope identifier or unique prefix, as shown by `fubix shelf list`.
        scope: String,
        /// Print the full capability link for this Drop.
        #[arg(long)]
        reveal_link: bool,
    },
    /// Rebuild the Shelf from the Recovery Key alone.
    Recover,
    /// Forget Drops that can no longer exist.
    Prune,
    /// Compact the local state database file to reclaim unused pages.
    Compact,
    /// Export the encrypted local Shelf to a file (mode 0600 on Unix).
    Export {
        /// Where to write the encrypted Shelf export.
        out: PathBuf,
    },
    /// Import an encrypted Shelf export file, preserving newer local checkpoints.
    Import {
        /// Path to the encrypted Shelf export file.
        input: PathBuf,
    },
    /// Show all pending local journals (creation, Head mutations, and destructive operations).
    Journal {
        /// Explicitly discard a stuck pending entry matching this ID or scope prefix.
        #[arg(long, value_name = "ID_OR_SCOPE")]
        discard: Option<String>,
        /// Confirm discarding a pending journal entry.
        #[arg(long)]
        yes: bool,
    },
    /// Write out local state that will not decrypt, before discarding it.
    Rescue {
        /// Where to write it.
        out: PathBuf,
    },
    /// Discard unreadable local Shelf state and journals after rescuing ciphertext.
    DiscardCorrupt {
        /// Confirm; this permanently clears unreadable local state on this device.
        #[arg(long)]
        yes: bool,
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
    match Box::pin(run(cli)).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let code = error.exit_code();
            match &error {
                CliError::Client(client) => eprintln!("{}", app::explain(client)),
                other => eprintln!("{other}"),
            }
            code
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "top-level command dispatch keeps every subcommand wiring in one auditable match"
)]
async fn run(cli: Cli) -> Result<()> {
    // `init` and `key combine` work before a service or local store exists.
    if let Command::Init {
        import,
        unsafe_plaintext,
        allow_empty_passphrase,
        force,
    } = cli.command
    {
        return init(
            &cli.options,
            InitOptions {
                origin: if import {
                    InitKeyOrigin::Import
                } else {
                    InitKeyOrigin::Generate
                },
                storage: if unsafe_plaintext {
                    InitKeyStorage::UnsafePlaintext
                } else {
                    InitKeyStorage::Wrapped {
                        allow_empty_passphrase,
                    }
                },
                force,
            },
        );
    }
    if let Command::Key {
        action: KeyAction::Combine { ref shares },
    } = cli.command
    {
        let style = if cli.options.plain || cli.options.json {
            render::Style::plain()
        } else {
            render::Style::detect()
        };
        return key_combine(shares, style, cli.options.json);
    }

    let options = cli.options;
    let context = Context::open(&options)?;
    match cli.command {
        Command::Init { .. } => unreachable!("handled above"),
        Command::Key { action } => key(&context, action),
        Command::New {
            files,
            title,
            ttl,
            name,
            attribution,
        } => {
            Box::pin(new(
                &context,
                &files,
                title,
                &ttl,
                &name,
                attribution.into(),
            ))
            .await
        }
        Command::Open {
            link,
            file,
            revision,
            output,
            extract,
            force,
            raw,
        } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            open(
                &context,
                capability,
                file.as_deref(),
                revision.as_deref(),
                output.as_deref(),
                extract.as_deref(),
                force,
                raw,
            )
            .await
        }
        Command::Edit { link, files, name } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(edit(&context, capability, &files, &name)).await
        }
        Command::History { link } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            history(&context, capability).await
        }
        Command::Hide {
            link,
            revision,
            from,
        } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(visibility(
                &context,
                capability,
                &revision,
                true,
                from.into(),
            ))
            .await
        }
        Command::Restore { link, revision } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(visibility(
                &context,
                capability,
                &revision,
                false,
                Audience::Everyone,
            ))
            .await
        }
        Command::Merge { link } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            Box::pin(merge(&context, capability)).await
        }
        Command::Rotate { link } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            Box::pin(rotate(&context, capability)).await
        }
        Command::Expiry { link, ttl } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(expiry(&context, capability, &ttl)).await
        }
        Command::Purge { link, yes } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            Box::pin(purge(&context, capability, yes)).await
        }
        Command::Remove { link, yes } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            remove(&context, capability, yes).await
        }
        Command::Repair {
            link,
            files,
            title,
            name,
            unanchored_destructive,
            yes,
        } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(repair(
                &context,
                capability,
                &files,
                title,
                &name,
                unanchored_destructive,
                yes,
            ))
            .await
        }
        Command::HistoricalImport {
            link,
            files,
            title,
            name,
            yes,
        } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(historical_import(
                &context, capability, &files, title, &name, yes,
            ))
            .await
        }
        Command::Share { link, tier } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            share(&context, capability, tier).await
        }
        Command::Status { link } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            status(&context, capability).await
        }
        Command::Sigil { link } => {
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            sigil(&context, &capability)
        }
        Command::Shelf { action } => shelf(&context, action).await,
        Command::Invite {
            rights,
            can_delegate,
            ttl,
            note,
        } => {
            let mut granted: Rights = rights.into();
            if can_delegate {
                granted = granted.union(Rights::DELEGATE);
            }
            invite(&context, granted, &ttl, &note)
        }
        Command::Grant { action } => match action {
            GrantAction::Offer {
                link,
                invitation,
                rights,
                can_delegate,
                ttl,
                depth,
                parent,
                parent_file,
                max_objects,
                max_bytes,
                yes,
            } => {
                let capability =
                    context.resolve_capability(Some(&link), options.link_file.as_deref())?;
                let mut granted: Rights = rights.into();
                if can_delegate {
                    granted = granted.union(Rights::DELEGATE);
                }
                let parent_token =
                    resolve_optional_token(parent.as_deref(), parent_file.as_deref())?;
                grant_offer(
                    &context,
                    capability,
                    &invitation,
                    granted,
                    &ttl,
                    depth,
                    parent_token.as_deref().map(String::as_str),
                    max_objects,
                    max_bytes,
                    yes,
                )
                .await
            }
            GrantAction::Install {
                link,
                grant,
                parent,
                parent_file,
            } => {
                let capability =
                    context.resolve_capability(Some(&link), options.link_file.as_deref())?;
                let parent_token =
                    resolve_optional_token(parent.as_deref(), parent_file.as_deref())?;
                Box::pin(grant_install(
                    &context,
                    capability,
                    &grant,
                    parent_token.as_deref().map(String::as_str),
                ))
                .await
            }
        },
        Command::Countersign {
            offer,
            offer_file,
            parent,
            parent_file,
        } => {
            let offer_text =
                resolve_required_token(offer.as_deref(), offer_file.as_deref(), "offer")?;
            let parent_token = resolve_optional_token(parent.as_deref(), parent_file.as_deref())?;
            countersign(
                &context,
                &offer_text,
                parent_token.as_deref().map(String::as_str),
            )
        }
        Command::Revoke { link, grant } => {
            let capability =
                context.resolve_capability(Some(&link), options.link_file.as_deref())?;
            Box::pin(revoke(&context, capability, &grant)).await
        }
        Command::Witness { action } => Box::pin(witness(&context, &options, action)).await,
    }
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum InitKeyOrigin {
    Generate,
    Import,
}

#[derive(Clone, Copy)]
enum InitKeyStorage {
    Wrapped { allow_empty_passphrase: bool },
    UnsafePlaintext,
}

#[derive(Clone, Copy)]
struct InitOptions {
    origin: InitKeyOrigin,
    storage: InitKeyStorage,
    force: bool,
}

fn init(options: &Options, init_opts: InitOptions) -> Result<()> {
    let import = matches!(init_opts.origin, InitKeyOrigin::Import);
    let (unsafe_plaintext, allow_empty_passphrase) = match init_opts.storage {
        InitKeyStorage::UnsafePlaintext => (true, false),
        InitKeyStorage::Wrapped {
            allow_empty_passphrase,
        } => (false, allow_empty_passphrase),
    };
    let force = init_opts.force;
    let cfg = app::CliConfigFile::load(options.config.as_deref())?;
    let path = options
        .key_file
        .clone()
        .or(cfg.key_file)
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

    let key = if import {
        if let Some(raw) = &options.recovery_key {
            recovery::decode(raw)?
        } else if let Ok(raw) = std::env::var("FUBIX_RECOVERY_KEY") {
            let raw = Zeroizing::new(raw);
            recovery::decode(&raw)?
        } else {
            let raw = Zeroizing::new(rpassword::prompt_password("Recovery Key to import: ")?);
            recovery::decode(&raw)?
        }
    } else {
        RecoveryKey::generate()?
    };

    let passphrase = if unsafe_plaintext {
        None
    } else if let Some(supplied) = app::resolve_passphrase(options)? {
        if supplied.is_empty() && !allow_empty_passphrase {
            return Err(CliError::Usage(
                "passphrase cannot be empty (pass --allow-empty-passphrase or --unsafe-plaintext if intentional)".into(),
            ));
        }
        Some(supplied)
    } else {
        let first = Zeroizing::new(rpassword::prompt_password("Passphrase for the key file: ")?);
        if first.is_empty() && !allow_empty_passphrase {
            return Err(CliError::Usage(
                "passphrase cannot be empty (pass --allow-empty-passphrase or --unsafe-plaintext if intentional)".into(),
            ));
        }
        let second = Zeroizing::new(rpassword::prompt_password("Again: ")?);
        if first != second {
            return Err(CliError::Usage("those passphrases do not match".into()));
        }
        Some(first)
    };
    keyfile::write(&path, &key, passphrase.as_deref().map(String::as_str))?;

    if options.json {
        println!(
            "{}",
            json!({
                "path": path.display().to_string(),
                "wrapped": !unsafe_plaintext,
                "imported": import,
                "check_word": recovery::fingerprint(&key),
                "recovery_key": recovery::encode(&key),
            })
        );
        return Ok(());
    }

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
            let key = context.recovery_key()?;
            if context.json {
                println!(
                    "{}",
                    json!({
                        "check_word": recovery::fingerprint(key),
                        "recovery_key": recovery::encode(key),
                    })
                );
            } else {
                print!("{}", render::recovery_key(key, context.style));
            }
            Ok(())
        }
        KeyAction::Rewrap {
            new_passphrase_file,
            unsafe_plaintext,
            allow_empty_passphrase,
        } => {
            let key = context.recovery_key()?;
            let passphrase = if unsafe_plaintext {
                None
            } else if let Some(path) = new_passphrase_file {
                let supplied = keyfile::read_passphrase_file(&path)?;
                if supplied.is_empty() && !allow_empty_passphrase {
                    return Err(CliError::Usage(
                        "new passphrase cannot be empty (pass --allow-empty-passphrase if intentional)".into(),
                    ));
                }
                Some(supplied)
            } else {
                let first = Zeroizing::new(rpassword::prompt_password("New passphrase: ")?);
                if first.is_empty() && !allow_empty_passphrase {
                    return Err(CliError::Usage(
                        "new passphrase cannot be empty (pass --allow-empty-passphrase if intentional)".into(),
                    ));
                }
                let second = Zeroizing::new(rpassword::prompt_password("Again: ")?);
                if first != second {
                    return Err(CliError::Usage("those passphrases do not match".into()));
                }
                Some(first)
            };
            keyfile::write(
                &context.key_file_path,
                key,
                passphrase.as_deref().map(String::as_str),
            )?;
            println!("Rewrapped key file at {}.", context.key_file_path.display());
            Ok(())
        }
        KeyAction::Split { threshold, shares } => {
            let parts = recovery::split(context.recovery_key()?, threshold, shares)?;
            if context.json {
                let encoded: Vec<String> = parts.iter().map(recovery::Share::encode).collect();
                println!(
                    "{}",
                    json!({
                        "threshold": threshold,
                        "shares": encoded,
                    })
                );
                return Ok(());
            }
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
        KeyAction::Combine { shares } => key_combine(&shares, context.style, context.json),
    }
}

fn key_combine(shares: &[String], style: render::Style, json_mode: bool) -> Result<()> {
    let inputs: Vec<Zeroizing<String>> = if shares.is_empty() {
        let raw = app::read_secret_text_stdin()?;
        raw.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| Zeroizing::new(line.to_owned()))
            .collect()
    } else {
        shares.iter().map(|s| Zeroizing::new(s.clone())).collect()
    };
    if inputs.is_empty() {
        return Err(CliError::Usage(
            "provide share tokens as arguments or one per line on standard input".into(),
        ));
    }
    let parsed = inputs
        .iter()
        .map(|text| recovery::Share::decode(text))
        .collect::<core::result::Result<Vec<_>, _>>()?;
    let key = recovery::combine(&parsed)?;
    if json_mode {
        println!(
            "{}",
            json!({
                "check_word": recovery::fingerprint(&key),
                "recovery_key": recovery::encode(&key),
            })
        );
        return Ok(());
    }
    print!("{}", render::recovery_key(&key, style));
    println!();
    println!(
        "{}",
        style.dim(
            "Reconstruction succeeded only after the inputs met their authenticated threshold, \
             belonged to one split set, had distinct indices, and matched the Recovery Key \
             commitment. Invalid or insufficient sets fail closed."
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
    if let Some(ref title_text) = title
        && title_text.len() > fubix_proto::objects::catalog::MAX_TITLE_LEN
    {
        return Err(CliError::Usage(format!(
            "title exceeds the {} byte Shelf limit ({} bytes given)",
            fubix_proto::objects::catalog::MAX_TITLE_LEN,
            title_text.len()
        )));
    }
    let document = read_document(files, title, stdin_name).await?;
    let lifetime = parse_ttl(ttl)?;
    let secrets = fubix_proto::keys::DropSecrets::generate()?;
    let scope = secrets.scope;
    let persona = context.persona(scope)?;

    let options = DropOptions {
        version: Version::with_suite(context.suite),
        attribution,
        lifetime,
        ..DropOptions::default()
    };

    let journal = context.mutation_journal()?;
    let local = context.local()?;

    // §6.2.29: record the intent before the first write, so an interruption
    // leaves something the user can still reach rather than an invisible orphan.
    let mut entry = local.begin("create drop", context.now())?;
    entry.capability = Some(
        Capability::owner(
            options.version,
            secrets.scope,
            secrets.root.clone(),
            secrets.authority.clone(),
        )
        .to_fragment(),
    );
    local.advance(&mut entry, fubix_client::Phase::Intended)?;
    // The journal callback re-opens this file at the exact pre-CAS boundary.
    std::mem::drop(local);

    let mut drop = Drop::create_journaled(
        &context.session,
        secrets,
        persona,
        &document,
        options,
        journal,
    )
    .await?;
    let capability = drop.capability().clone();

    let mut local = context.local()?;
    entry.capability = Some(capability.to_fragment());
    local.advance(&mut entry, fubix_client::Phase::HeadWritten)?;
    let mut shelf = context.load_shelf(&mut local)?;
    shelf.observe_authenticated(&drop, context.now())?;
    shelf.annotate(scope, document.title.clone(), Vec::new());
    context.save_shelf(&mut local, &mut shelf).await?;
    local.complete(&entry)?;
    std::mem::drop(local);
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;

    if context.json {
        println!(
            "{}",
            json!({
                "scope": scope.to_base32(),
                "link": capability.to_link(&context.origin),
                "tier": capability.tier().name(),
                "generation": drop.head().generation,
                "expiry_unix": drop.head().expiry.as_secs(),
                "absolute_max_expiry_unix": drop.head().absolute_max_expiry.as_secs(),
            })
        );
        return Ok(());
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

#[expect(
    clippy::too_many_arguments,
    reason = "open supports file selection, historical revision, raw stdout, and safe binary extraction"
)]
#[expect(
    clippy::too_many_lines,
    reason = "open handles extract, output file, JSON, and sanitized TTY stdout paths together"
)]
async fn open(
    context: &Context,
    capability: Capability,
    file: Option<&str>,
    revision: Option<&str>,
    output: Option<&Path>,
    extract: Option<&Path>,
    force: bool,
    raw: bool,
) -> Result<()> {
    let drop = open_drop(context, capability).await?;
    let document = match revision {
        Some(prefix) => {
            let target = resolve_revision(&drop, prefix)?;
            drop.document_at(target)?
        }
        None => drop.document()?,
    };

    if let Some(dir) = extract {
        extract_document(&document, dir, force)?;
        if context.json {
            let names: Vec<&str> = document.files.iter().map(|f| f.name.as_str()).collect();
            println!(
                "{}",
                json!({
                    "extracted_to": dir.display().to_string(),
                    "files": names,
                })
            );
        } else {
            println!(
                "Extracted {} file(s) to {}.",
                document.files.len(),
                dir.display()
            );
        }
        warn_if_forked(context, &drop);
        return Ok(());
    }

    if let Some(out_path) = output {
        let selected = match file {
            Some(name) => document
                .files
                .iter()
                .find(|entry| entry.name == name)
                .ok_or_else(|| CliError::Usage(format!("this Drop has no file named `{name}`")))?,
            None => match document.files.as_slice() {
                [single] => single,
                [] => return Err(CliError::Usage("this Drop contains no files".into())),
                _ => {
                    return Err(CliError::Usage(
                        "this Drop contains multiple files; specify --file <name> with --output or use --extract <dir>"
                            .into(),
                    ));
                }
            },
        };
        write_exact_file(out_path, &selected.content, force)?;
        if context.json {
            println!(
                "{}",
                json!({
                    "file": selected.name,
                    "bytes": selected.content.len(),
                    "output": out_path.display().to_string(),
                })
            );
        } else {
            println!(
                "Wrote {} ({} bytes) to {}.",
                selected.name,
                selected.content.len(),
                out_path.display()
            );
        }
        warn_if_forked(context, &drop);
        return Ok(());
    }

    if context.json {
        let files_json: Vec<_> = document
            .files
            .iter()
            .filter(|entry| file.is_none_or(|name| entry.name == name))
            .map(|entry| {
                let text = core::str::from_utf8(&entry.content).ok();
                json!({
                    "name": entry.name,
                    "bytes": entry.content.len(),
                    "utf8": text,
                    "base64": text.is_none().then(|| data_encoding::BASE64.encode(&entry.content)),
                })
            })
            .collect();
        if file.is_some() && files_json.is_empty() {
            return Err(CliError::Usage(format!(
                "this Drop has no file named `{}`",
                file.unwrap_or_default()
            )));
        }
        println!(
            "{}",
            json!({
                "scope": drop.capability().scope.to_base32(),
                "generation": drop.head().generation,
                "forked": drop.is_forked(),
                "title": document.title,
                "files": files_json,
            })
        );
        return Ok(());
    }

    let sanitize_tty = !raw && context.style.is_enabled();
    let mut stdout = std::io::stdout().lock();
    match file {
        Some(name) => {
            let found = document
                .files
                .iter()
                .find(|entry| entry.name == name)
                .ok_or_else(|| CliError::Usage(format!("this Drop has no file named `{name}`")))?;
            write_content_to_stdout(&mut stdout, &found.content, raw, sanitize_tty)?;
        }
        None => {
            for (index, entry) in document.files.iter().enumerate() {
                if document.files.len() > 1 {
                    if index > 0 {
                        writeln!(stdout)?;
                    }
                    let safe_name = if sanitize_tty {
                        render::sanitize_terminal_text(&entry.name)
                    } else {
                        entry.name.clone()
                    };
                    writeln!(
                        stdout,
                        "{}",
                        context.style.strong(&format!("--- {safe_name} ---"))
                    )?;
                }
                write_content_to_stdout(&mut stdout, &entry.content, raw, sanitize_tty)?;
            }
        }
    }
    stdout.flush()?;
    warn_if_forked(context, &drop);
    Ok(())
}

fn write_content_to_stdout(
    stdout: &mut impl std::io::Write,
    content: &[u8],
    raw: bool,
    sanitize_tty: bool,
) -> Result<()> {
    if raw {
        stdout.write_all(content)?;
    } else {
        let text = String::from_utf8_lossy(content);
        if sanitize_tty {
            stdout.write_all(render::sanitize_terminal_text(&text).as_bytes())?;
        } else {
            stdout.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

fn warn_if_forked(context: &Context, drop: &Drop<'_>) {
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
}

fn write_exact_file(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(CliError::KeyFileSymlink(path.display().to_string()));
    }
    if path.exists() && !force {
        return Err(CliError::NotConfirmed(
            "output file already exists; pass --force to overwrite it",
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).truncate(true);
    if force {
        options.create(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn safe_extract_filename(raw: &str) -> Result<String> {
    let base = Path::new(raw)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| CliError::Usage(format!("refusing unsafe file name `{raw}`")))?;
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains('/')
        || base.contains('\\')
        || base.contains('\0')
    {
        return Err(CliError::Usage(format!(
            "refusing unsafe file name `{raw}`"
        )));
    }
    Ok(base.to_owned())
}

fn extract_document(document: &Document, dir: &Path, force: bool) -> Result<()> {
    if std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(CliError::KeyFileSymlink(dir.display().to_string()));
    }
    std::fs::create_dir_all(dir)?;
    let mut seen = std::collections::BTreeSet::new();
    for entry in &document.files {
        let name = safe_extract_filename(&entry.name)?;
        if !seen.insert(name.clone()) {
            return Err(CliError::Usage(format!(
                "conflicting extracted file name `{name}`"
            )));
        }
        write_exact_file(&dir.join(&name), &entry.content, force)?;
    }
    Ok(())
}

async fn edit(
    context: &Context,
    capability: Capability,
    files: &[PathBuf],
    stdin_name: &str,
) -> Result<()> {
    let mut drop = open_mutating_drop(context, capability).await?;
    let existing = drop.document().ok();
    let document = read_document(
        files,
        existing.and_then(|document| document.title),
        stdin_name,
    )
    .await?;
    let hash = drop.edit(&document).await?;
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
    if context.json {
        println!(
            "{}",
            json!({
                "revision": hash.to_hex(),
                "generation": drop.head().generation,
            })
        );
        return Ok(());
    }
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

async fn history(context: &Context, capability: Capability) -> Result<()> {
    let drop = open_drop(context, capability).await?;
    let views = drop.history();
    if context.json {
        let items: Vec<_> = views
            .iter()
            .map(|view| {
                json!({
                    "hash": view.hash.to_hex(),
                    "is_head": view.is_head,
                    "is_merge": view.is_merge(),
                    "attested": view.attested,
                    "client_time_unix": view.client_time().as_secs(),
                    "sigil": view.sigil.label(),
                    "hidden": view.hidden.map(|a| format!("{a:?}")),
                })
            })
            .collect();
        println!("{}", json!({ "revisions": items }));
        return Ok(());
    }
    print!("{}", render::history(&views, context.now(), context.style));
    Ok(())
}

async fn visibility(
    context: &Context,
    capability: Capability,
    revision: &str,
    hide: bool,
    audience: Audience,
) -> Result<()> {
    let mut drop = open_mutating_drop(context, capability).await?;
    let target = resolve_revision(&drop, revision)?;
    if hide {
        drop.hide(target, audience).await?;
        context.finish_mutations().await?;
        witness_after_write(context, &mut drop).await;
        println!(
            "{}",
            context.style.warn(
                "Hidden from ordinary listings. The ciphertext is still on the service and \
                 anyone with the key can still read it. Use `fubix purge --yes` for atomic \
                 full-history compaction or `fubix remove --yes` to remove the whole Drop."
            )
        );
    } else {
        drop.restore(target).await?;
        context.finish_mutations().await?;
        witness_after_write(context, &mut drop).await;
        println!("Restored.");
    }
    Ok(())
}

async fn merge(context: &Context, capability: Capability) -> Result<()> {
    let mut drop = open_mutating_drop(context, capability).await?;
    if !drop.is_forked() {
        println!("Nothing to merge: this Drop has one current version.");
        return Ok(());
    }
    let hash = drop.merge().await?;
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
    println!(
        "{}  {}",
        context
            .style
            .accent(&hash.to_hex().chars().take(10).collect::<String>()),
        context.style.dim("merged; every branch's version was kept")
    );
    Ok(())
}

async fn rotate(context: &Context, capability: Capability) -> Result<()> {
    let mut drop = open_mutating_drop(context, capability).await?;
    let epoch = drop.rotate().await?;
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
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

async fn expiry(context: &Context, capability: Capability, ttl: &str) -> Result<()> {
    let mut drop = open_mutating_drop(context, capability).await?;
    let requested = context.now().saturating_add(parse_ttl(ttl)?);
    let granted = drop.set_expiry(requested).await?;
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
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

async fn purge(context: &Context, capability: Capability, yes: bool) -> Result<()> {
    if !yes {
        return Err(CliError::NotConfirmed(
            "this retains the current document and removes prior content history from the service; \
             pass --yes",
        ));
    }
    context.mutation_journal()?;
    let scope = capability.scope;
    let recovering = context
        .local()?
        .pending_destructive()?
        .iter()
        .any(|operation| {
            operation.scope == scope
                && operation.operation == fubix_proto::wire::Operation::CompactHistory
        });
    let mut drop = open_mutating_drop(context, capability).await?;
    if !recovering {
        drop.purge_history().await?;
    }
    // Compaction anchors and retires its destructive journal itself. Publish
    // the resulting Shelf; there is no ordinary CAS journal to finish here.
    let mut local = context.local()?;
    let mut shelf = context.load_shelf(&mut local)?;
    context.save_shelf(&mut local, &mut shelf).await?;
    std::mem::drop(local);
    witness_after_write(context, &mut drop).await;
    println!("Prior revision history removed from this service.");
    println!(
        "{}",
        context.style.warn(
            "The current document snapshot and the history-removal intent were committed atomically. Removed revisions cannot be reconstructed from this service."
        )
    );
    println!("{}", context.style.dim(residual_removal_statement()));
    Ok(())
}

async fn remove(context: &Context, capability: Capability, yes: bool) -> Result<()> {
    if !yes {
        return Err(CliError::NotConfirmed(
            "this removes the Drop and its history from the service and cannot be undone; \
             pass --yes",
        ));
    }
    context.mutation_journal()?;
    let scope = capability.scope;
    let mut local = context.local()?;
    let shelf = context.load_shelf(&mut local)?;
    let already_deleted = shelf.destructive_receipt(scope).is_some_and(|receipt| {
        receipt.operation == fubix_proto::wire::Operation::Delete
            && !context.now().is_at_or_after(receipt.absolute_max_expiry)
    });
    let mut pending: Vec<_> = local
        .pending_mutations()?
        .into_iter()
        .filter(|mutation| mutation.scope == scope)
        .collect();
    if pending.len() > 1 {
        return Err(fubix_client::ClientError::LocalState(
            "multiple pending Head mutations exist for one Drop".into(),
        )
        .into());
    }
    let destructive: Vec<_> = local
        .pending_destructive()?
        .into_iter()
        .filter(|operation| operation.scope == scope)
        .collect();
    if destructive.len() > 1 {
        return Err(fubix_client::ClientError::LocalState(
            "multiple destructive operations exist for one Drop".into(),
        )
        .into());
    }
    let snapshot_handoff = match (pending.as_slice(), destructive.as_slice()) {
        ([], _) | (_, []) => false,
        ([mutation], [operation]) if operation.follows_locally_anchored_snapshot(mutation)? => true,
        _ => {
            return Err(fubix_client::ClientError::LocalState(
                "incompatible Head and destructive journals coexist for one Drop".into(),
            )
            .into());
        }
    };
    let checkpoints: Vec<_> = shelf
        .get(scope)
        .and_then(|entry| entry.checkpoint.clone())
        .into_iter()
        .collect();
    std::mem::drop(local);
    if snapshot_handoff {
        context.finish_mutations().await?;
        pending.clear();
    }
    let journal = context.mutation_journal()?;
    let mut terminal_delete = already_deleted;
    if let Some(operation) = destructive.first() {
        Drop::reconcile_destructive(&context.session, operation, journal.clone()).await?;
        terminal_delete = operation.operation == fubix_proto::wire::Operation::Delete;
    }
    if !terminal_delete && let Some(mutation) = pending.first().cloned() {
        let mut drop = Drop::open_reconciling_mutation(
            &context.session,
            capability.clone(),
            context.persona(scope)?,
            checkpoints.clone(),
            Some(mutation),
            Some(journal.clone()),
        )
        .await?;
        context.finish_mutations().await?;
        drop.set_mutation_journal(journal.clone());
        drop.delete().await?;
    } else if !terminal_delete {
        let mut deletion = Drop::open_for_deletion(
            &context.session,
            capability,
            context.persona(scope)?,
            checkpoints,
        )
        .await?;
        deletion.set_mutation_journal(journal);
        deletion.delete().await?;
    }
    let mut local = context.local()?;
    let mut shelf = context.load_shelf(&mut local)?;
    shelf.forget(scope);
    context.save_shelf(&mut local, &mut shelf).await?;
    println!("Removed from the service.");
    println!("{}", context.style.dim(residual_removal_statement()));
    Ok(())
}

async fn repair(
    context: &Context,
    capability: Capability,
    files: &[PathBuf],
    title: Option<String>,
    stdin_name: &str,
    unanchored_destructive: bool,
    yes: bool,
) -> Result<()> {
    if !yes {
        return Err(CliError::NotConfirmed(
            "repair quarantines history; pass --yes to confirm",
        ));
    }
    let journal = context.mutation_journal()?;
    let document = read_document(files, title, stdin_name).await?;
    let persona = context.persona(capability.scope)?;
    let mut handle = if unanchored_destructive {
        Drop::open_for_unanchored_destructive_recovery(&context.session, capability, persona)
            .await?
    } else {
        let mut local = context.local()?;
        if local
            .pending_mutations()?
            .iter()
            .any(|op| op.scope == capability.scope)
            || local
                .pending_destructive()?
                .iter()
                .any(|op| op.scope == capability.scope)
        {
            return Err(CliError::Usage(
                "reconcile pending operations before anchored repair".into(),
            ));
        }
        let shelf = context.load_shelf(&mut local)?;
        let checkpoint = shelf
            .get(capability.scope)
            .and_then(|entry| entry.checkpoint.clone())
            .ok_or_else(|| CliError::Usage("anchored repair requires a local checkpoint".into()))?;
        let policy = context.witness_policy.as_ref().ok_or_else(|| {
            CliError::Usage("configure independent witness pins for anchored repair".into())
        })?;
        Drop::open_for_pinned_repair(&context.session, capability, persona, checkpoint, policy)
            .await?
    };
    handle.set_mutation_journal(journal);
    let mut repaired = if unanchored_destructive {
        handle.repair_unanchored_destructive(&document).await?
    } else {
        handle.repair(&document).await?
    };
    context.finish_mutations().await?;
    witness_after_write(context, &mut repaired).await;
    println!(
        "Repaired at generation {} (prior history quarantined).",
        repaired.head().generation
    );
    Ok(())
}

async fn historical_import(
    context: &Context,
    capability: Capability,
    files: &[PathBuf],
    title: Option<String>,
    stdin_name: &str,
    yes: bool,
) -> Result<()> {
    if !yes {
        return Err(CliError::NotConfirmed(
            "historical import writes a fresh parentless snapshot into the current lineage; pass --yes",
        ));
    }
    let mut drop = open_mutating_drop(context, capability).await?;
    let document = read_document(files, title, stdin_name).await?;
    let hash = drop.historical_import(&document).await?;
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
    println!(
        "Imported snapshot {} at generation {}.",
        hash.to_hex().chars().take(10).collect::<String>(),
        drop.head().generation
    );
    Ok(())
}

const fn residual_removal_statement() -> &'static str {
    "This removes bytes from this service. It does not reach anything a reader already \
     downloaded, screenshotted, or copied, and it cannot reach backups the operator may still \
     hold. The address stays reserved until the original 180-day boundary."
}

async fn share(context: &Context, capability: Capability, tier: ShareTier) -> Result<()> {
    let derived = match tier {
        ShareTier::Read => {
            let drop = open_drop(context, capability).await?;
            drop.capability().to_read_only(drop.head().key_epoch)?
        }
        ShareTier::Control => {
            capability.require(Rights::CONTROLLER)?;
            capability
        }
    };
    if context.json {
        println!(
            "{}",
            json!({
                "tier": derived.tier().name(),
                "rights": derived.rights.to_string(),
                "link": derived.to_link(&context.origin),
                "complete_key": derived.content.is_complete(),
            })
        );
        return Ok(());
    }
    print!(
        "{}",
        render::share(&derived, &context.origin, context.style)
    );
    Ok(())
}

async fn status(context: &Context, capability: Capability) -> Result<()> {
    let drop = open_drop(context, capability).await?;
    let checkpoint = context
        .witness_policy
        .as_ref()
        .and_then(|policy| drop.witnessed_checkpoint(policy));
    let witness = if let Some(cp) = checkpoint.as_ref() {
        WitnessState::IndependentQuorum {
            tree_size: cp
                .witness_tree_heads
                .iter()
                .map(|h| h.tree_size)
                .min()
                .unwrap_or(0),
            operators: u8::try_from(cp.witness_tree_heads.len()).unwrap_or(u8::MAX),
            threshold: 2,
        }
    } else if context.profile() == ShelfProfile::Ephemeral {
        WitnessState::None
    } else {
        WitnessState::LocalCheckpoint {
            generation: drop.head().generation,
            observed_at: context.now(),
        }
    };
    let state = SecurityState::of(
        drop.capability(),
        drop.head(),
        context.session.network_profile(),
        context.profile(),
        ClientIntegrity::NativeUnverified,
        witness,
    );

    if context.json {
        let rows: Vec<_> = state
            .rows()
            .into_iter()
            .map(|row| {
                json!({
                    "label": row.label,
                    "value": row.value,
                    "detail": row.detail,
                })
            })
            .collect();
        let grants: Vec<_> = drop
            .head()
            .grants
            .iter()
            .map(|record| {
                json!({
                    "grant_id": record.grant_id.to_base32(),
                    "rights": record.rights.to_string(),
                    "revoked": record.revoked,
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "scope": drop.capability().scope.to_base32(),
                "generation": drop.head().generation,
                "key_epoch": drop.head().key_epoch,
                "rows": rows,
                "honesty_statement": state.honesty_statement(),
                "witnessed_generation": checkpoint.as_ref().map(|cp| cp.generation),
                "grants": grants,
            })
        );
        return Ok(());
    }

    print!("{}", render::security(&state, context.style));
    if let Some(cp) = checkpoint {
        println!(
            "Witnessed generation {} (current head {}).",
            cp.generation,
            drop.head().generation
        );
    }

    if !drop.head().grants.is_empty() {
        println!();
        println!("{}", context.style.strong("grants"));
        for record in &drop.head().grants {
            println!(
                "  {}  {}  {}",
                context.style.dim(&record.grant_id.to_base32()),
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

fn sigil(context: &Context, capability: &Capability) -> Result<()> {
    let persona = context.persona(capability.scope)?;
    let sigil = Sigil::from_persona(persona.public());
    if context.json {
        println!(
            "{}",
            json!({
                "alias": sigil.alias(),
                "short_fingerprint": sigil.short_fingerprint(),
                "fingerprint": sigil.fingerprint(),
            })
        );
        return Ok(());
    }
    print!("{}", render::sigil(&sigil, context.style));
    Ok(())
}

// ---------------------------------------------------------------------------
// Shelf
// ---------------------------------------------------------------------------

#[expect(
    clippy::too_many_lines,
    reason = "Shelf subcommands share read-only/writable local state and journal formatting"
)]
async fn shelf(context: &Context, action: ShelfAction) -> Result<()> {
    match action {
        ShelfAction::List => {
            let shelf = context.load_shelf_readonly()?;
            if context.json {
                let entries: Vec<_> = shelf
                    .entries()
                    .map(|entry| {
                        let tier = entry.best_authority().map_or("read", |a| {
                            fubix_proto::capability::Tier::of(a.rights).name()
                        });
                        json!({
                            "scope": entry.scope.to_base32(),
                            "short_scope": entry.scope.short(),
                            "title": entry.title,
                            "tier": tier,
                            "expiry_unix": entry.expiry.as_secs(),
                            "absolute_max_expiry_unix": entry.absolute_max_expiry.as_secs(),
                            "generation": entry.checkpoint.as_ref().map(|c| c.generation),
                            "freshness": entry.freshness.statement(),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    json!({
                        "profile": format!("{:?}", shelf.profile()),
                        "entries": entries,
                    })
                );
                return Ok(());
            }
            print!("{}", render::shelf(&shelf, context.now(), context.style));
            Ok(())
        }
        ShelfAction::Show { scope, reveal_link } => {
            let shelf = context.load_shelf_readonly()?;
            let needle = scope.trim().to_ascii_lowercase();
            let matches: Vec<_> = shelf
                .entries()
                .filter(|entry| {
                    let full = entry.scope.to_base32().to_ascii_lowercase();
                    let short = entry.scope.short().to_ascii_lowercase();
                    full.starts_with(&needle) || short.starts_with(&needle)
                })
                .collect();
            let entry = match matches.as_slice() {
                [single] => *single,
                [] => {
                    return Err(CliError::Usage(format!(
                        "no Drop in the local Shelf matches `{scope}`"
                    )));
                }
                many => {
                    return Err(CliError::Usage(format!(
                        "`{scope}` matches {} Drops in the local Shelf; give more characters",
                        many.len()
                    )));
                }
            };
            let best = entry.best_authority();
            let link = best
                .and_then(|authority| Capability::parse(&authority.capability).ok())
                .map(|cap| cap.to_link(&context.origin));
            if context.json {
                println!(
                    "{}",
                    json!({
                        "scope": entry.scope.to_base32(),
                        "title": entry.title,
                        "tier": best.map_or("read", |a| fubix_proto::capability::Tier::of(a.rights).name()),
                        "generation": entry.checkpoint.as_ref().map(|c| c.generation),
                        "expiry_unix": entry.expiry.as_secs(),
                        "absolute_max_expiry_unix": entry.absolute_max_expiry.as_secs(),
                        "freshness": entry.freshness.statement(),
                        "link": reveal_link.then_some(link).flatten(),
                    })
                );
                return Ok(());
            }
            println!(
                "{}  {}",
                context.style.strong("scope"),
                entry.scope.to_base32()
            );
            if let Some(title) = &entry.title {
                println!(
                    "{}  {}",
                    context.style.strong("title"),
                    render::sanitize_terminal_text(title)
                );
            }
            if let Some(authority) = best {
                println!(
                    "{}  {} ({})",
                    context.style.strong("authority"),
                    fubix_proto::capability::Tier::of(authority.rights).name(),
                    authority.rights
                );
            }
            if let Some(checkpoint) = &entry.checkpoint {
                println!(
                    "{}  generation {}",
                    context.style.strong("checkpoint"),
                    checkpoint.generation
                );
            }
            println!(
                "{}  {} left (at most {})",
                context.style.strong("expiry"),
                render::humanize(entry.time_remaining(context.now())),
                render::humanize(entry.maximum_remaining(context.now()))
            );
            println!(
                "{}  {}",
                context.style.strong("freshness"),
                entry.freshness.statement()
            );
            if reveal_link {
                if let Some(full_link) = link {
                    println!();
                    println!("{}", context.style.accent(&full_link));
                }
            } else {
                println!();
                println!(
                    "{}",
                    context.style.dim(&format!(
                        "Pass `--reveal-link` to print the secret capability link, or use `@{}` directly in Drop commands.",
                        entry.scope.short()
                    ))
                );
            }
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
            let skipped = report.skipped_unavailable;
            let recovered = report.into_complete()?;
            let mut local = context.local()?;
            let mut shelf = context.load_shelf(&mut local)?;
            shelf
                .merge_recovered(&context.session, &recovered, recovery, context.now())
                .await?;
            context.save_shelf(&mut local, &mut shelf).await?;
            if skipped > 0 {
                eprintln!(
                    "{}",
                    context.style.dim(&format!(
                        "Skipped {skipped} expired, deleted, or revoked catalog entry(ies)."
                    ))
                );
            }
            print!("{}", render::shelf(&shelf, context.now(), context.style));
            Ok(())
        }
        ShelfAction::Prune => {
            let mut local = context.local()?;
            let mut shelf = context.load_shelf(&mut local)?;
            let removed = shelf.prune(context.now());
            context.save_shelf(&mut local, &mut shelf).await?;
            println!("Forgot {removed} Drop(s) that can no longer exist.");
            Ok(())
        }
        ShelfAction::Compact => {
            let mut local = context.local()?;
            let compacted = local.compact()?;
            println!(
                "{}",
                if compacted {
                    "Compacted local state database."
                } else {
                    "Local state database is already compact."
                }
            );
            Ok(())
        }
        ShelfAction::Export { out } => {
            let shelf = context.load_shelf_readonly()?;
            let key = context.state_key()?;
            let sealed = fubix_client::shelf::export(&shelf, &key)?;
            keyfile::atomic_write(&out, &sealed)?;
            println!(
                "Exported encrypted Shelf ({} Drop(s), {} bytes) to {}.",
                shelf.len(),
                sealed.len(),
                out.display()
            );
            Ok(())
        }
        ShelfAction::Import { input } => {
            let bytes = std::fs::read(&input)?;
            let key = context.state_key()?;
            let roots = context.roots()?;
            let imported =
                fubix_client::shelf::import(&bytes, &key, context.profile(), Some(roots))?;
            let mut local = context.local()?;
            let mut shelf = context.load_shelf(&mut local)?;
            let mut merged_count = 0usize;
            for entry in imported.entries() {
                shelf.merge_entry(entry.clone())?;
                merged_count = merged_count.saturating_add(1);
            }
            context.save_shelf(&mut local, &mut shelf).await?;
            println!(
                "Imported {merged_count} Drop descriptor(s) into local Shelf (now {} total).",
                shelf.len()
            );
            Ok(())
        }
        ShelfAction::Journal { discard, yes } => {
            if let Some(target) = discard {
                if !yes {
                    return Err(CliError::NotConfirmed(
                        "discarding a pending local journal entry removes crash-recovery evidence; pass --yes",
                    ));
                }
                return discard_journal_entry(context, &target);
            }
            let Some(ro) = context.local_readonly()? else {
                println!("Nothing unfinished.");
                return Ok(());
            };
            let pending_create = ro.pending()?;
            let pending_mutations = ro.pending_mutations()?;
            let pending_destructive = ro.pending_destructive()?;
            if pending_create.is_empty()
                && pending_mutations.is_empty()
                && pending_destructive.is_empty()
            {
                println!("Nothing unfinished.");
                return Ok(());
            }
            for entry in pending_create {
                println!(
                    "[create] {}  {}  {}",
                    context.style.dim(&entry.id.short()),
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
            for mutation in pending_mutations {
                println!(
                    "[mutation] {}  scope {}  gen {}  phase {:?}",
                    context.style.dim(&mutation.request_nonce.short()),
                    context.style.accent(&mutation.scope.short()),
                    mutation.successor.generation,
                    mutation.phase
                );
            }
            for operation in pending_destructive {
                println!(
                    "[destructive] {}  scope {}  op {:?}  phase {:?}",
                    context.style.dim(&operation.operation_id.short()),
                    context.style.accent(&operation.scope.short()),
                    operation.operation,
                    operation.phase
                );
            }
            Ok(())
        }
        ShelfAction::Rescue { out } => {
            let local = context.local()?;
            let bytes = local
                .unreadable_shelf()?
                .ok_or_else(|| CliError::Usage("there is no stored Shelf to rescue".into()))?;
            keyfile::atomic_write(&out, &bytes)?;
            println!("Wrote the stored ciphertext to {}.", out.display());
            println!(
                "{}",
                context.style.dim(
                    "Nothing was discarded. If you recover the key that opens it, this file can \
                     still be read. To clear local state afterwards, run `fubix shelf discard-corrupt --yes`."
                )
            );
            Ok(())
        }
        ShelfAction::DiscardCorrupt { yes } => {
            if !yes {
                return Err(CliError::NotConfirmed(
                    "this permanently discards unreadable local Shelf ciphertext and journals; \
                     run `fubix shelf rescue <file>` first and pass --yes",
                ));
            }
            let mut local = context.local()?;
            local.discard_unreadable_shelf()?;
            println!("Cleared unreadable local Shelf state and pending journals.");
            Ok(())
        }
    }
}

fn discard_journal_entry(context: &Context, prefix: &str) -> Result<()> {
    let needle = prefix.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err(CliError::Usage(
            "provide a journal ID or scope prefix".into(),
        ));
    }
    let local = context.local()?;
    let mut removed = 0usize;
    for entry in local.pending()? {
        if (entry
            .id
            .to_base32()
            .to_ascii_lowercase()
            .starts_with(&needle)
            || entry.id.short().to_ascii_lowercase().starts_with(&needle))
            && local.discard_pending_journal(entry.id)?
        {
            removed = removed.saturating_add(1);
        }
    }
    for mutation in local.pending_mutations()? {
        if (mutation
            .request_nonce
            .to_base32()
            .to_ascii_lowercase()
            .starts_with(&needle)
            || mutation
                .scope
                .to_base32()
                .to_ascii_lowercase()
                .starts_with(&needle))
            && local.discard_pending_mutation(mutation.request_nonce)?
        {
            removed = removed.saturating_add(1);
        }
    }
    for operation in local.pending_destructive()? {
        if (operation
            .operation_id
            .to_base32()
            .to_ascii_lowercase()
            .starts_with(&needle)
            || operation
                .scope
                .to_base32()
                .to_ascii_lowercase()
                .starts_with(&needle))
            && local.discard_pending_destructive(operation.operation_id)?
        {
            removed = removed.saturating_add(1);
        }
    }
    if removed == 0 {
        return Err(CliError::Usage(format!(
            "no pending journal entry matches `{prefix}`"
        )));
    }
    println!("Discarded {removed} pending journal entry(ies).");
    Ok(())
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
        context.suite,
        rights,
        context.now().saturating_add(parse_ttl(ttl)?),
        note,
    );
    let token = envelope::encode(envelope::INVITATION, &delegate.invitation);
    if context.json {
        println!(
            "{}",
            json!({
                "invitation": token,
                "fingerprint": delegate.fingerprint().label(),
                "long_fingerprint": delegate.fingerprint().fingerprint(),
                "requested_rights": rights.to_string(),
            })
        );
        return Ok(());
    }

    println!("{}", context.style.strong("Invitation"));
    println!();
    println!("  {}", context.style.accent(&token));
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

#[expect(
    clippy::too_many_arguments,
    reason = "the CLI exposes each signed Grant policy limit as an explicit option"
)]
async fn grant_offer(
    context: &Context,
    capability: Capability,
    invitation_raw: &str,
    rights: Rights,
    ttl: &str,
    depth: u8,
    parent: Option<&str>,
    max_objects: u32,
    max_bytes: u64,
    yes: bool,
) -> Result<()> {
    let invitation_text = if invitation_raw.trim() == "-" {
        app::read_secret_text_stdin()?
    } else {
        Zeroizing::new(invitation_raw.trim().to_owned())
    };
    let invitation: fubix_proto::objects::Invitation =
        envelope::decode(envelope::INVITATION, &invitation_text)?;

    let fingerprint = Sigil::from_seed_bytes(&invitation.api_public_key.to_bytes());
    eprintln!(
        "Invitation fingerprint: {} ({})",
        fingerprint.label(),
        fingerprint.fingerprint()
    );
    eprintln!("Requested rights:       {}", invitation.requested_rights);
    if !invitation.note.is_empty() {
        eprintln!(
            "Invitation note:        {}",
            render::sanitize_terminal_text(&invitation.note)
        );
    }
    if !yes {
        return Err(CliError::NotConfirmed(
            "compare the invitation fingerprint out of band with the recipient, then re-run with --yes",
        ));
    }

    let drop = open_drop(context, capability).await?;

    let quota = fubix_proto::objects::GrantQuota {
        child_objects: max_objects,
        child_bytes: max_bytes,
        history_objects: fubix_proto::objects::GrantQuota::FAIR
            .history_objects
            .min(max_objects),
        attachment_bytes: fubix_proto::objects::GrantQuota::FAIR
            .attachment_bytes
            .min(max_bytes),
        grant_objects: fubix_proto::objects::GrantQuota::FAIR
            .grant_objects
            .min(max_objects),
        authorization_objects: fubix_proto::objects::GrantQuota::FAIR
            .authorization_objects
            .min(max_objects),
    };
    if !quota.is_valid() {
        return Err(CliError::Usage(
            "Grant quotas must be non-zero, within Drop limits, and leave valid class budgets"
                .into(),
        ));
    }
    let terms = OfferTerms {
        rights,
        valid_from: Timestamp::EPOCH,
        valid_until: context.now().saturating_add(parse_ttl(ttl)?),
        max_delegation_depth: depth,
        quota,
        epochs: vec![drop.head().key_epoch],
    };
    let grant_id = GrantId::random()?;
    let parent: Option<fubix_proto::objects::Grant> = parent
        .map(|token| envelope::decode(envelope::GRANT, token))
        .transpose()?;
    let (offer, signature) = match parent.as_ref() {
        Some(parent) => drop.offer_subgrant(parent, &invitation, &terms, grant_id)?,
        None => drop.offer_grant(&invitation, &terms, grant_id)?,
    };
    let signed = envelope::SignedOffer { offer, signature };
    let encoded = envelope::encode(envelope::OFFER, &signed);
    if context.json {
        println!(
            "{}",
            json!({
                "grant_id": grant_id.to_base32(),
                "invitation_fingerprint": fingerprint.label(),
                "rights": rights.to_string(),
                "offer": encoded,
            })
        );
        return Ok(());
    }

    println!("{}", context.style.strong("Grant offer"));
    println!();
    println!("  {}", context.style.accent(&encoded));
    println!();
    println!(
        "{}",
        context.style.dim(
            "It is not in force until they countersign it and you install the result with \
             `fubix grant install <control-link> <countersigned-token>`."
        )
    );
    Ok(())
}

async fn grant_install(
    context: &Context,
    capability: Capability,
    token_raw: &str,
    parent: Option<&str>,
) -> Result<()> {
    let token_text = if token_raw.trim() == "-" {
        app::read_secret_text_stdin()?
    } else {
        Zeroizing::new(token_raw.trim().to_owned())
    };
    let grant: fubix_proto::objects::Grant = envelope::decode(envelope::GRANT, &token_text)?;
    let parent: Option<fubix_proto::objects::Grant> = parent
        .map(|token| envelope::decode(envelope::GRANT, token))
        .transpose()?;
    let mut drop = open_mutating_drop(context, capability).await?;
    match parent.as_ref() {
        Some(parent) => drop.install_subgrant(&grant, parent).await?,
        None => drop.install_grant(&grant).await?,
    }
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
    if context.json {
        println!(
            "{}",
            json!({
                "grant_id": grant.offer.grant_id.to_base32(),
                "rights": grant.offer.rights.to_string(),
                "generation": drop.head().generation,
            })
        );
        return Ok(());
    }
    println!(
        "Installed Grant {} with {}.",
        grant.offer.grant_id.to_base32(),
        grant.offer.rights
    );
    Ok(())
}

fn countersign(context: &Context, offer: &str, parent_token: Option<&str>) -> Result<()> {
    let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
    let parent: Option<fubix_proto::objects::Grant> = parent_token
        .map(|token| envelope::decode(envelope::GRANT, token))
        .transpose()?;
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

    let scope = delegate.inspect(&signed.offer)?.scope;
    let persona = context.persona(scope)?;

    let (grant, capability) = match parent.as_ref() {
        Some(parent_grant) => delegate.countersign_subgrant(
            signed.offer,
            signed.signature,
            parent_grant,
            context.now(),
            &persona,
        )?,
        None => delegate.countersign(
            signed.offer,
            signed.signature,
            Rights::CONTROLLER,
            context.now(),
            &persona,
        )?,
    };
    let grant_encoded = envelope::encode(envelope::GRANT, &grant);
    if context.json {
        println!(
            "{}",
            json!({
                "grant_id": grant.offer.grant_id.to_base32(),
                "link": capability.to_link(&context.origin),
                "grant": grant_encoded,
            })
        );
        return Ok(());
    }

    println!("{}", context.style.strong("Countersigned"));
    println!();
    print!(
        "{}",
        render::share(&capability, &context.origin, context.style)
    );
    println!();
    println!("Send this back so the grantor can install it:");
    println!();
    println!("  {}", context.style.accent(&grant_encoded));
    Ok(())
}

async fn revoke(context: &Context, capability: Capability, grant_query: &str) -> Result<()> {
    let mut drop = open_mutating_drop(context, capability).await?;
    let grant_id = resolve_grant_id(&drop, grant_query)?;
    drop.revoke_grant(grant_id).await?;
    context.finish_mutations().await?;
    witness_after_write(context, &mut drop).await;
    println!("Revoked Grant {}.", grant_id.to_base32());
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

/// The original write is already durable when automatic witnessing starts.
async fn witness_after_write(context: &Context, drop: &mut Drop<'_>) {
    if let Some(policy) = &context.witness_policy
        && drop
            .capability()
            .rights
            .contains(fubix_proto::rights::Rights::CONTROLLER)
        && let Err(error) = sync_pinned_witnesses(context, drop, policy).await
    {
        eprintln!(
            "Write saved. Witness sync needs attention ({error}). Retry with fubix witness sync."
        );
    }
}

async fn sync_pinned_witnesses(
    context: &Context,
    drop: &mut Drop<'_>,
    policy: &fubix_proto::witness::WitnessPolicy,
) -> Result<u64> {
    use fubix_client::transport::Transport as _;
    use fubix_proto::codec::{Decode as _, Encode as _};
    use fubix_proto::objects::WitnessCheckpoint;
    use fubix_witness::wire::{ENDPOINT_SUBMIT, SubmitRequest};
    let generation = drop.head().generation;
    if drop
        .witnessed_checkpoint(policy)
        .is_some_and(|cp| cp.generation.checked_add(1) == Some(generation))
    {
        return Ok(generation - 1);
    }
    let manifest = drop.head_manifest()?;
    let mut receipts = Vec::new();
    for operator in &context.witnesses {
        let key = policy
            .pinned()
            .iter()
            .copied()
            .find(|pin| {
                data_encoding::HEXLOWER
                    .encode(&pin.to_bytes())
                    .eq_ignore_ascii_case(&operator.pubkey)
            })
            .ok_or_else(|| CliError::Usage("unconfigured witness public key".into()))?;
        let prior = drop
            .head()
            .witnesses
            .iter()
            .find(|r| r.tree_head.witness == key)
            .map(|r| &r.tree_head);
        let request = SubmitRequest {
            manifest_generation: generation,
            manifest_digest: manifest,
            prior_tree_size: prior.map(|h| h.tree_size),
        };
        let raw = context
            .http_transport_for(&operator.url)?
            .send(ENDPOINT_SUBMIT, request.to_canonical())
            .await?;
        let receipt = WitnessCheckpoint::from_canonical(&raw)
            .map_err(|_| CliError::Usage("invalid witness response".into()))?;
        if !receipt.verify_for(generation, manifest, key, prior) {
            return Err(fubix_client::ClientError::Verification(
                "invalid pinned witness receipt".into(),
            )
            .into());
        }
        receipts.push(receipt);
    }
    drop.record_witnesses(receipts).await?;
    context.finish_mutations().await?;
    Ok(generation)
}

#[expect(
    clippy::too_many_lines,
    reason = "witness subcommand handles sth, submit, and consistency verification together"
)]
async fn witness(context: &Context, options: &Options, action: WitnessAction) -> Result<()> {
    use fubix_client::transport::Transport as _;
    use fubix_proto::codec::{Decode as _, Encode as _};
    use fubix_proto::crypto::{Digest, VerifyingKey};
    use fubix_proto::objects::WitnessCheckpoint;
    use fubix_proto::witness::{SignedTreeHead, verify_consistency};
    use fubix_witness::wire::{
        ConsistencyRequest, ConsistencyResponse, ENDPOINT_CONSISTENCY, ENDPOINT_STH,
        ENDPOINT_SUBMIT, SubmitRequest,
    };

    fn parse_hex32(raw: &str, label: &str) -> Result<[u8; 32]> {
        let decoded = data_encoding::HEXLOWER_PERMISSIVE
            .decode(raw.trim().as_bytes())
            .map_err(|_| CliError::Usage(format!("{label} must be 64 hexadecimal characters")))?;
        decoded.as_slice().try_into().map_err(|_| {
            CliError::Usage(format!("{label} must be exactly 32 bytes (64 hex chars)"))
        })
    }

    match action {
        WitnessAction::Sync { link } => {
            let policy = context.witness_policy.as_ref().ok_or_else(|| {
                CliError::Usage("configure witness endpoints and pins first".into())
            })?;
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            let mut drop = open_mutating_drop(context, capability).await?;
            drop.capability()
                .require(fubix_proto::rights::Rights::CONTROLLER)
                .map_err(fubix_client::ClientError::from)?;
            let generation = sync_pinned_witnesses(context, &mut drop, policy).await?;
            if context.json {
                println!("{}", json!({"witnessed":true, "generation":generation}));
            } else {
                println!("Witnessed generation {generation}.");
            }
            Ok(())
        }
        WitnessAction::Sth { url, pubkey } => {
            let http = context.http_transport_for(&url)?;
            let raw = http
                .get(ENDPOINT_STH)
                .await
                .map_err(fubix_client::ClientError::from)?;
            let sth = SignedTreeHead::from_canonical(&raw).map_err(|_| {
                CliError::Client(fubix_client::ClientError::Verification(
                    "witness returned malformed SignedTreeHead".into(),
                ))
            })?;
            if !sth.verify() {
                return Err(CliError::Client(fubix_client::ClientError::Verification(
                    "witness SignedTreeHead signature failed verification".into(),
                )));
            }
            if let Some(expected_hex) = pubkey {
                let expected = VerifyingKey::from_bytes(&parse_hex32(&expected_hex, "pubkey")?)
                    .map_err(|_| CliError::Usage("invalid Ed25519 verifying key".into()))?;
                if sth.witness != expected {
                    return Err(CliError::Client(fubix_client::ClientError::Verification(
                        "witness public key does not match pinned --pubkey".into(),
                    )));
                }
            }
            let witness_hex = data_encoding::HEXLOWER.encode(&sth.witness.to_bytes());
            let root_hex = sth.root.to_hex();
            if context.json {
                println!(
                    "{}",
                    json!({
                        "witness_key": witness_hex,
                        "tree_size": sth.tree_size,
                        "root": root_hex,
                        "signed_at": sth.signed_at.as_secs(),
                        "signed_head": data_encoding::HEXLOWER.encode(&sth.to_canonical()),
                        "verified": true,
                    })
                );
            } else {
                println!("witness_key  {witness_hex}");
                println!("tree_size    {}", sth.tree_size);
                println!("root         {root_hex}");
                println!("signed_at    {}", sth.signed_at.as_secs());
            }
            Ok(())
        }
        WitnessAction::Submit {
            url,
            link,
            pubkey,
            prior_size,
            prior_head,
        } => {
            let previous = prior_head
                .map(|hex| {
                    let bytes = data_encoding::HEXLOWER_PERMISSIVE
                        .decode(hex.as_bytes())
                        .map_err(|_| CliError::Usage("invalid prior head hex".into()))?;
                    SignedTreeHead::from_canonical(&bytes)
                        .map_err(|_| CliError::Usage("invalid prior signed tree head".into()))
                })
                .transpose()?;
            let pinned = pubkey
                .as_deref()
                .map(|hex| {
                    VerifyingKey::from_bytes(&parse_hex32(hex, "pubkey")?)
                        .map_err(|_| CliError::Usage("invalid Ed25519 verifying key".into()))
                })
                .transpose()?;
            if let Some(head) = &previous
                && (!head.verify()
                    || Some(head.witness) != pinned
                    || prior_size.is_some_and(|size| size != head.tree_size))
            {
                return Err(CliError::Usage(
                    "prior head does not match the pinned witness or size".into(),
                ));
            }
            let capability =
                context.resolve_capability(link.as_deref(), options.link_file.as_deref())?;
            let drop = open_drop(context, capability).await?;
            let generation = drop.head().generation;
            let manifest = drop.head_manifest()?;
            let request = SubmitRequest {
                manifest_generation: generation,
                manifest_digest: manifest,
                prior_tree_size: previous.as_ref().map(|head| head.tree_size),
            };
            let http = context.http_transport_for(&url)?;
            let raw = http
                .send(ENDPOINT_SUBMIT, request.to_canonical())
                .await
                .map_err(fubix_client::ClientError::from)?;
            let checkpoint = WitnessCheckpoint::from_canonical(&raw).map_err(|_| {
                CliError::Client(fubix_client::ClientError::Verification(
                    "witness returned malformed WitnessCheckpoint".into(),
                ))
            })?;
            let pinned = pinned.unwrap_or(checkpoint.tree_head.witness);
            if !checkpoint.verify_for(generation, manifest, pinned, previous.as_ref()) {
                return Err(CliError::Client(fubix_client::ClientError::Verification(
                    "witness receipt failed target, inclusion, or consistency verification".into(),
                )));
            }
            let witness_hex =
                data_encoding::HEXLOWER.encode(&checkpoint.tree_head.witness.to_bytes());
            if context.json {
                println!(
                    "{}",
                    json!({
                        "witness_key": witness_hex,
                        "manifest_generation": checkpoint.manifest_generation,
                        "manifest_digest": checkpoint.manifest_digest.to_hex(),
                        "leaf_index": checkpoint.leaf_index,
                        "tree_size": checkpoint.tree_head.tree_size,
                        "root": checkpoint.tree_head.root.to_hex(),
                        "signed_at": checkpoint.tree_head.signed_at.as_secs(),
                        "signed_head": data_encoding::HEXLOWER.encode(&checkpoint.tree_head.to_canonical()),
                        "inclusion_proof_len": checkpoint.inclusion_proof.len(),
                        "consistency_proof_len": checkpoint.consistency_proof.len(),
                    })
                );
            } else {
                println!(
                    "Committed generation {} to witness {} at leaf {} (tree_size={}, root={}).",
                    checkpoint.manifest_generation,
                    witness_hex,
                    checkpoint.leaf_index,
                    checkpoint.tree_head.tree_size,
                    checkpoint.tree_head.root.to_hex(),
                );
            }
            Ok(())
        }
        WitnessAction::Verify {
            url,
            pubkey,
            old_size,
            old_root,
        } => {
            let pinned = VerifyingKey::from_bytes(&parse_hex32(&pubkey, "pubkey")?)
                .map_err(|_| CliError::Usage("invalid Ed25519 verifying key".into()))?;
            let old_digest = Digest::from_bytes(parse_hex32(&old_root, "old_root")?);
            let http = context.http_transport_for(&url)?;
            let raw = http
                .send(
                    ENDPOINT_CONSISTENCY,
                    ConsistencyRequest { old_size }.to_canonical(),
                )
                .await
                .map_err(fubix_client::ClientError::from)?;
            let response = ConsistencyResponse::from_canonical(&raw).map_err(|_| {
                CliError::Client(fubix_client::ClientError::Verification(
                    "witness returned malformed ConsistencyResponse".into(),
                ))
            })?;
            if response.tree_head.witness != pinned || !response.tree_head.verify() {
                return Err(CliError::Client(fubix_client::ClientError::Verification(
                    "witness tree head signature or pinned key failed verification".into(),
                )));
            }
            if !verify_consistency(
                old_size,
                old_digest,
                response.tree_head.tree_size,
                response.tree_head.root,
                &response.proof,
            ) {
                return Err(CliError::Client(fubix_client::ClientError::Verification(
                    "witness consistency proof failed — possible log equivocation".into(),
                )));
            }
            if context.json {
                println!(
                    "{}",
                    json!({
                        "consistent": true,
                        "old_size": old_size,
                        "new_size": response.tree_head.tree_size,
                        "new_root": response.tree_head.root.to_hex(),
                        "signed_head": data_encoding::HEXLOWER.encode(&response.tree_head.to_canonical()),
                        "proof_nodes": response.proof.len(),
                    })
                );
            } else {
                println!(
                    "Consistent: tree grew cleanly from size {old_size} to {} (root {}).",
                    response.tree_head.tree_size,
                    response.tree_head.root.to_hex()
                );
            }
            Ok(())
        }
    }
}

fn resolve_grant_id(drop: &Drop<'_>, query: &str) -> Result<GrantId> {
    let trimmed = query.trim();
    if let Some(exact) = GrantId::from_base32(trimmed) {
        return Ok(exact);
    }
    let needle = trimmed.to_ascii_lowercase();
    if needle.is_empty() {
        return Err(CliError::Usage("that is not a grant identifier".into()));
    }
    let matches: Vec<GrantId> = drop
        .head()
        .grants
        .iter()
        .map(|record| record.grant_id)
        .filter(|id| id.to_base32().to_ascii_lowercase().starts_with(&needle))
        .collect();
    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(CliError::Usage(format!(
            "no Grant in this Drop matches `{query}`"
        ))),
        many => Err(CliError::Usage(format!(
            "`{query}` matches {} Grants; give more characters",
            many.len()
        ))),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn resolve_optional_token(
    arg: Option<&str>,
    file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = file {
        return app::read_secret_text_file(path).map(Some);
    }
    if let Some(raw) = arg {
        let trimmed = raw.trim();
        if trimmed == "-" {
            return app::read_secret_text_stdin().map(Some);
        }
        return Ok(Some(Zeroizing::new(trimmed.to_owned())));
    }
    Ok(None)
}

fn resolve_required_token(
    arg: Option<&str>,
    file: Option<&Path>,
    name: &str,
) -> Result<Zeroizing<String>> {
    resolve_optional_token(arg, file)?.ok_or_else(|| {
        CliError::Usage(format!(
            "provide a {name} token, `-` for stdin, or `--{name}-file <path>`"
        ))
    })
}

async fn open_mutating_drop(context: &Context, capability: Capability) -> Result<Drop<'_>> {
    context.mutation_journal()?;
    open_drop(context, capability).await
}

async fn open_drop(context: &Context, capability: Capability) -> Result<Drop<'_>> {
    let persona = context.persona(capability.scope)?;
    if context.profile() == ShelfProfile::Ephemeral {
        return Drop::open(&context.session, capability, persona)
            .await
            .map_err(CliError::from);
    }

    let mut local = context.local()?;
    let mut shelf = context.load_shelf(&mut local)?;
    if shelf
        .destructive_receipt(capability.scope)
        .is_some_and(|receipt| {
            receipt.operation == fubix_proto::wire::Operation::Delete
                && !context.now().is_at_or_after(receipt.absolute_max_expiry)
        })
    {
        return Err(fubix_client::ClientError::Verification(
            "Drop contradicts a locally anchored terminal Delete receipt".into(),
        )
        .into());
    }
    let destructive: Vec<_> = local
        .pending_destructive()?
        .into_iter()
        .filter(|operation| operation.scope == capability.scope)
        .collect();
    if destructive.len() > 1 {
        return Err(fubix_client::ClientError::LocalState(
            "multiple destructive operations exist for one Drop".into(),
        )
        .into());
    }
    let mut pending: Vec<_> = local
        .pending_mutations()?
        .into_iter()
        .filter(|mutation| mutation.scope == capability.scope)
        .collect();
    if pending.len() > 1 {
        return Err(fubix_client::ClientError::LocalState(
            "multiple pending Head mutations exist for one Drop".into(),
        )
        .into());
    }
    let snapshot_handoff = match (pending.as_slice(), destructive.as_slice()) {
        ([], _) | (_, []) => false,
        ([mutation], [operation]) if operation.follows_locally_anchored_snapshot(mutation)? => true,
        _ => {
            return Err(fubix_client::ClientError::LocalState(
                "incompatible Head and destructive journals coexist for one Drop".into(),
            )
            .into());
        }
    };
    std::mem::drop(local);
    if snapshot_handoff {
        context.finish_mutations().await?;
        pending.clear();
    }
    let has_pending = !pending.is_empty();
    if let Some(operation) = destructive.first() {
        Drop::reconcile_destructive(&context.session, operation, context.mutation_journal()?)
            .await?;
        if operation.operation == fubix_proto::wire::Operation::Delete {
            return Err(fubix_client::ClientError::Unavailable.into());
        }
        let mut refreshed = context.local()?;
        shelf = context.load_shelf(&mut refreshed)?;
    }
    let checkpoints: Vec<_> = shelf
        .get(capability.scope)
        .and_then(|entry| entry.checkpoint.clone())
        .into_iter()
        .collect();
    let mut drop = Drop::open_reconciling_mutation(
        &context.session,
        capability,
        persona,
        checkpoints,
        pending.into_iter().next(),
        has_pending
            .then(|| context.mutation_journal())
            .transpose()?,
    )
    .await
    .map_err(CliError::from)?;
    let mut local = context.local()?;
    shelf = context.load_shelf(&mut local)?;
    shelf.record_authenticated(&drop.authenticated_observation()?, context.now())?;
    local.save_shelf(&shelf)?;
    std::mem::drop(local);
    if has_pending {
        context.finish_mutations().await?;
    }
    drop.set_mutation_journal(context.mutation_journal()?);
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
    let max_bytes = fubix_proto::objects::document::MAX_FILE_LEN;
    let mut document = Document {
        title,
        files: Vec::new(),
    };
    let mut total_bytes = 0usize;
    if files.is_empty() {
        use tokio::io::AsyncReadExt as _;
        let mut content = Vec::new();
        tokio::io::stdin()
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut content)
            .await?;
        if content.len() > max_bytes {
            return Err(CliError::Usage(format!(
                "standard input exceeds the {max_bytes} byte document limit"
            )));
        }
        document.files.push(DocumentFile {
            name: stdin_name.to_owned(),
            kind: media_kind(stdin_name),
            content,
        });
    } else {
        use tokio::io::AsyncReadExt as _;
        for path in files {
            let meta = tokio::fs::metadata(path).await?;
            if meta.len() > max_bytes as u64 {
                return Err(CliError::Usage(format!(
                    "`{}` exceeds the {max_bytes} byte document limit",
                    path.display()
                )));
            }
            let remaining = max_bytes.saturating_sub(total_bytes);
            let file = tokio::fs::File::open(path).await?;
            let mut content = Vec::new();
            file.take((remaining as u64).saturating_add(1))
                .read_to_end(&mut content)
                .await?;
            total_bytes = total_bytes.saturating_add(content.len());
            if total_bytes > max_bytes {
                return Err(CliError::Usage(format!(
                    "combined file content exceeds the {max_bytes} byte document limit"
                )));
            }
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
    let parsed = crate::duration::parse(text).map_err(|()| {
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
    fn history_compaction_confirmation_is_explicit() {
        let unconfirmed = Cli::try_parse_from(["fubix", "purge", "controller-link"]).unwrap();
        assert!(matches!(
            unconfirmed.command,
            Command::Purge { yes: false, .. }
        ));
        let confirmed =
            Cli::try_parse_from(["fubix", "purge", "controller-link", "--yes"]).unwrap();
        assert!(matches!(
            confirmed.command,
            Command::Purge { yes: true, .. }
        ));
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

    #[test]
    fn safe_extract_filename_rejects_traversal() {
        assert_eq!(safe_extract_filename("notes.txt").unwrap(), "notes.txt");
        assert!(safe_extract_filename("..").is_err());
        assert!(safe_extract_filename("").is_err());
        assert!(safe_extract_filename("foo\0bar").is_err());
    }
}
