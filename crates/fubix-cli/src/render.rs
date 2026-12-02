//! Terminal rendering.
//!
//! The interface constraints in §11 of the requirements report are not
//! decoration, and they apply as much to a terminal as to a browser:
//!
//! * the Recovery Key is shown behind a loss-is-permanent gate that is not
//!   skippable;
//! * the share output distinguishes a link that carries the key from one that
//!   does not, and states the residual risk at the moment of copying;
//! * hide and purge are visibly different actions with different consequences;
//! * "delete from the service" is never rendered as "delete";
//! * the security-state panel is always available and never reduced to one word.

use core::fmt::Write as _;

use fubix_client::status::SecurityState;
use fubix_client::{RevisionView, Shelf};
use fubix_proto::capability::Capability;
use fubix_proto::keys::RecoveryKey;
use fubix_proto::objects::{Audience, CatalogDescriptor};
use fubix_proto::recovery;
use fubix_proto::sigil::Sigil;
use fubix_proto::time::{Duration, Timestamp};

/// ANSI styling, disabled when the output is not a terminal or `NO_COLOR` is set.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Style {
    enabled: bool,
}

impl Style {
    /// Detects whether styling is appropriate.
    pub(crate) fn detect() -> Self {
        use std::io::IsTerminal as _;
        let disabled = !std::io::stdout().is_terminal()
            || std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").is_ok_and(|term| term == "dumb");
        Self { enabled: !disabled }
    }

    /// Styling that emits nothing, for piped output and tests.
    pub(crate) const fn plain() -> Self {
        Self { enabled: false }
    }

    /// Whether ANSI styling is enabled (which also implies interactive stdout).
    pub(crate) const fn is_enabled(self) -> bool {
        self.enabled
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\u{1b}[{code}m{text}\u{1b}[0m")
        } else {
            text.to_owned()
        }
    }

    /// Emphasis.
    pub(crate) fn strong(self, text: &str) -> String {
        self.wrap("1", text)
    }

    /// De-emphasis.
    pub(crate) fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    /// The accent used for a Drop's own identity.
    pub(crate) fn accent(self, text: &str) -> String {
        self.wrap("38;5;205", text)
    }

    /// A warning that the user must read.
    pub(crate) fn warn(self, text: &str) -> String {
        self.wrap("38;5;214", text)
    }
}

/// The Recovery Key, behind the gate §11 requires.
///
/// Nothing here is skippable and nothing is softened. A Recovery Key that is
/// lost is not recoverable by anyone, and assumption `A-08` is blunt about the
/// historical base rate for users retaining a written secret: design the loss
/// path as the primary path.
pub(crate) fn recovery_key(key: &RecoveryKey, style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.strong("Your Recovery Key"));
    let _ = writeln!(out);
    let _ = writeln!(out, "    {}", style.accent(&recovery::encode_grouped(key)));
    let _ = writeln!(out);
    let _ = writeln!(out, "    check word  {}", recovery::fingerprint(key));
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        style.warn(
            "Write this down now. It is the only way back to your Drops from a clean device.\n\
             Nobody — including whoever runs this service — can recover it or reset it for you.\n\
             It is not a wallet seed; do not type it into wallet software."
        )
    );
    out
}

/// The share sheet: which link, what it carries, and what cannot be undone.
pub(crate) fn share(capability: &Capability, origin: &str, style: Style) -> String {
    let mut out = String::new();
    let tier = capability.tier();
    let _ = writeln!(out, "{} link", style.strong(tier.name()));
    let _ = writeln!(out, "    {}", style.accent(&capability.to_link(origin)));
    let _ = writeln!(out);
    let _ = writeln!(out, "    carries      {}", capability.rights);
    let _ = writeln!(
        out,
        "    key          {}",
        if capability.content.is_complete() {
            "in the link"
        } else {
            "split: this link is useless without the second secret"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", style.warn(Capability::residual_risk()));
    out
}

/// The revision timeline.
pub(crate) fn history(views: &[RevisionView], now: Timestamp, style: Style) -> String {
    let mut out = String::new();
    for view in views {
        let marker = if view.is_head { "*" } else { " " };
        let hash: String = view.hash.to_hex().chars().take(10).collect();
        let age = humanize(now.saturating_since(view.client_time()));
        let mut flags = Vec::new();
        if view.is_merge() {
            flags.push("merge".to_owned());
        }
        match view.hidden {
            Some(Audience::Everyone) => flags.push("hidden".to_owned()),
            Some(Audience::Readers) => flags.push("hidden from readers".to_owned()),
            None => {}
        }
        if !view.attested {
            flags.push("UNVERIFIED".to_owned());
        }
        let suffix = if flags.is_empty() {
            String::new()
        } else {
            format!("  [{}]", flags.join(", "))
        };
        let identity = if view.attribution == fubix_proto::objects::AttributionMode::Audit {
            view.sigil.label()
        } else {
            view.attribution.to_string()
        };

        let _ = writeln!(
            out,
            "{marker} {}  {}  {}{}",
            style.dim(&hash),
            style.accent(&identity),
            style.dim(&format!("{age} ago (claimed)")),
            style.warn(&suffix)
        );
    }
    if out.is_empty() {
        let _ = writeln!(out, "no revisions");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        style.dim(
            "Times are what the author's own device claimed. They are not evidence of when \
             anything happened."
        )
    );
    out
}

/// A Sigil, rendered as an identicon beside its label.
pub(crate) fn sigil(sigil: &Sigil, style: Style) -> String {
    let grid = sigil.identicon();
    let [red, green, blue] = sigil.colour();
    let mut out = String::new();
    for (index, row) in grid.iter().enumerate() {
        let mut line = String::new();
        for cell in row {
            if *cell {
                if style.enabled {
                    let _ = write!(
                        line,
                        "\u{1b}[38;2;{red};{green};{blue}m\u{2588}\u{2588}\u{1b}[0m"
                    );
                } else {
                    line.push_str("##");
                }
            } else {
                line.push_str("  ");
            }
        }
        match index {
            1 => {
                let _ = writeln!(out, "{line}   {}", style.strong(&sigil.alias()));
            }
            2 => {
                let _ = writeln!(out, "{line}   {}", style.dim(&sigil.short_fingerprint()));
            }
            4 => {
                let _ = writeln!(out, "{line}   {}", style.dim(&sigil.fingerprint()));
            }
            _ => {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    let _ = writeln!(
        out,
        "{}",
        style.dim(
            "The picture and the short code are for recognising a collaborator, not for \
             trusting one. Compare the long fingerprint out of band when it matters."
        )
    );
    out
}

/// The security-state panel.
pub(crate) fn security(state: &SecurityState, style: Style) -> String {
    let mut out = String::new();
    for row in state.rows() {
        let _ = writeln!(
            out,
            "{}  {}",
            style.strong(&format!("{:<12}", row.label)),
            row.value
        );
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!("              {}", row.detail))
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", style.warn(state.honesty_statement()));
    out
}

/// The Shelf listing.
pub(crate) fn shelf(shelf: &Shelf, now: Timestamp, style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {}",
        style.strong(&format!("{} drop(s)", shelf.len())),
        style.dim(shelf.profile().statement())
    );
    let _ = writeln!(out);
    for entry in shelf.entries() {
        let _ = writeln!(out, "{}", entry_line(entry, now, style));
    }
    if shelf.is_empty() {
        let _ = writeln!(out, "{}", style.dim("nothing here yet"));
    }
    out
}

/// Strips ANSI escape sequences and C0/C1 control characters from untrusted
/// text before rendering to a terminal, preserving newlines and tabs.
pub(crate) fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            // Skip CSI (`ESC [ ... final`) or OSC (`ESC ] ... BEL/ST`) sequences.
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{07}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(ch);
        } else if ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        {
            // Replace non-printable control / bidirectional override characters.
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

fn entry_line(entry: &CatalogDescriptor, now: Timestamp, style: Style) -> String {
    let title = sanitize_terminal_text(entry.title.as_deref().unwrap_or("untitled"));
    let authority = entry.best_authority();
    let tier = authority.map_or(fubix_proto::capability::Tier::Read, |authority| {
        fubix_proto::capability::Tier::of(authority.rights)
    });
    format!(
        "  {}  {}  {}  {}  {}",
        style.dim(&entry.scope.short()),
        style.accent(&format!("{title:<28}")),
        style.dim(&format!("{:<8}", tier.name())),
        style.dim(&format!(
            "{} left (at most {})",
            humanize(entry.time_remaining(now)),
            humanize(entry.maximum_remaining(now))
        )),
        if entry.freshness == fubix_proto::objects::CheckpointFreshness::Unanchored {
            style.warn(entry.freshness.statement())
        } else {
            style.dim(entry.freshness.statement())
        }
    )
}

/// A duration, rounded for a person.
pub(crate) fn humanize(duration: Duration) -> String {
    duration.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::keys::DropSecrets;
    use fubix_proto::suite::Version;

    #[test]
    fn the_recovery_key_is_shown_behind_an_unskippable_warning() {
        let key = RecoveryKey::generate().unwrap();
        let text = recovery_key(&key, Style::plain());
        assert!(text.contains(&recovery::encode_grouped(&key)));
        assert!(text.contains("only way back"));
        assert!(text.contains("Nobody"));
        assert!(text.contains("not a wallet seed"));
    }

    #[test]
    fn the_share_sheet_states_the_residual_risk_and_the_exact_authority() {
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let text = share(&capability, "https://drop.example", Style::plain());
        assert!(text.contains("control link"));
        assert!(text.contains("read+append+edit"));
        assert!(text.contains("cannot be recalled"));
        assert!(text.contains("in the link"));

        let reader = capability.to_read_only(0).unwrap();
        let text = share(&reader, "https://drop.example", Style::plain());
        assert!(text.starts_with("read link"));
        assert!(!text.contains("delete"));
    }

    #[test]
    fn timestamps_are_labelled_as_claimed_by_their_author() {
        let text = history(&[], Timestamp::EPOCH, Style::plain());
        assert!(text.contains("not evidence"));
    }

    #[test]
    fn a_sigil_is_labelled_as_a_recognition_aid() {
        let sigil = Sigil::from_seed_bytes(b"someone");
        let text = sigil_text(&sigil);
        assert!(text.contains(&sigil.alias()));
        assert!(text.contains(&sigil.fingerprint()));
        assert!(text.contains("not for \ntrusting") || text.contains("not for trusting"));
    }

    fn sigil_text(value: &Sigil) -> String {
        sigil(value, Style::plain())
    }

    #[test]
    fn styling_emits_nothing_when_disabled() {
        let key = RecoveryKey::generate().unwrap();
        assert!(!recovery_key(&key, Style::plain()).contains('\u{1b}'));
        assert!(!sigil_text(&Sigil::from_seed_bytes(b"x")).contains('\u{1b}'));
    }
}
