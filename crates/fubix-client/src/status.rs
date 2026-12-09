//! The security-state panel (§5.1.7).
//!
//! §5.1.7 requires the interface to expose the *actual* authority and residual
//! risk rather than a generic lock icon, and §7 forbids representing any profile
//! with the word "secure". This module is the model behind that panel: seven
//! named properties, each with a value and a plain-language consequence, and one
//! statement that cannot be dismissed.
//!
//! The seven are separate because §18.1 says they are: content confidentiality,
//! at-rest unlinkability, live unlinkability, source-address privacy,
//! access-pattern privacy, rollback consistency, and transcript deniability are
//! independent, and none implies another. A panel that collapses them into one
//! indicator is not a simplification; it is a false statement.

use core::fmt;

use fubix_proto::capability::{Capability, Tier};
use fubix_proto::objects::AttributionMode;
use fubix_proto::rights::Rights;
use fubix_proto::suite::Suite;
use fubix_proto::time::Timestamp;

use crate::transport::NetworkProfile;

/// How much the client trusts the code it is running (§5.1.3, §19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientIntegrity {
    /// Code delivered by the application origin on each load.
    ///
    /// `R-CLIENT-01`: this mode explicitly trusts the origin. An origin that can
    /// serve code can serve code that exports keys and fragments, and no header,
    /// pinning scheme, or service worker changes that. Service-worker persistence
    /// in particular is *not* an origin-independent root of trust (`R-CLIENT-03`,
    /// §5.2.4): the worker's own update fetch does not route through the worker.
    BrowserOrigin,
    /// An installed browser extension whose signing provenance is checked externally.
    InstalledExtension,
    /// An installed, signed bundle.
    ///
    /// Better code integrity where the platform supports it, and platform-
    /// specific rather than universal (§5.1.3).
    SignedBundle,
    /// A native binary without verified release provenance.
    NativeUnverified,
    /// A signed, reproducible native binary.
    ///
    /// `R-CLIENT-02`: the only profile that addresses an actively hostile origin.
    SignedNative,
}

impl ClientIntegrity {
    /// What this profile does and does not protect against.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::BrowserOrigin => {
                "the application origin serves this code on every load and is trusted to do so; \
                 an origin that is compelled or compromised can serve code that exports your keys"
            }
            Self::InstalledExtension => {
                "this client runs from the installed extension package; verify its signer and release contents independently"
            }
            Self::SignedBundle => {
                "an installed signed bundle; better code integrity where the platform supports \
                 it, and not available everywhere"
            }
            Self::NativeUnverified => {
                "a native client with no verified release signature or reproducible-build \
                 attestation; it avoids live web-origin replacement but its provenance is unverified"
            }
            Self::SignedNative => {
                "a signed, reproducible native client; the only profile that resists a hostile \
                 application origin"
            }
        }
    }

    /// Whether this profile resists an actively hostile origin.
    pub const fn resists_hostile_origin(self) -> bool {
        matches!(self, Self::SignedNative)
    }
}

/// How a Shelf is recovered (§7.1–7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShelfProfile {
    /// Profile E: no Shelf. The link is the only recovery material.
    Ephemeral,
    /// Profile L: a local encrypted Shelf, no server catalog.
    LocalOnly,
    /// Profile R: an epoch-sharded catalog, recoverable from the Recovery Key.
    Recoverable,
}

impl ShelfProfile {
    /// What this profile costs and what it buys.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::Ephemeral => {
                "no Shelf: the link is the only way back to this Drop, and losing it is final"
            }
            Self::LocalOnly => {
                "local Shelf only: the service holds no catalog; recovery on a clean device \
                 requires the encrypted export you made"
            }
            Self::Recoverable => {
                "recoverable Shelf: your Recovery Key rebuilds the list on a clean device, and a \
                 recovery scan is a pattern the service can group"
            }
        }
    }

    /// Whether a clean device can be recovered from the Recovery Key alone.
    pub const fn recovers_from_root(self) -> bool {
        matches!(self, Self::Recoverable)
    }
}

/// Whether an independent consistency witness is in use (§13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WitnessState {
    /// No witness. Rollback and equivocation are detectable only against a local
    /// checkpoint, and only for state this device has seen before.
    None,
    /// A local checkpoint exists from a previous visit.
    LocalCheckpoint {
        /// The generation last observed.
        generation: u64,
        /// When it was observed, by this device's clock.
        observed_at: Timestamp,
    },
    /// A witness run by the application operator has attested to the history.
    ApplicationOperated {
        /// The witness log size at the last checkpoint.
        tree_size: u64,
    },
    /// One separately operated, explicitly pinned witness is configured.
    SinglePinned {
        /// The witness log size at the last checkpoint.
        tree_size: u64,
    },
    /// A threshold of separately operated pinned witnesses agrees.
    IndependentQuorum {
        /// Smallest log size among the accepted checkpoints.
        tree_size: u64,
        /// Number of configured independent operators.
        operators: u8,
        /// Number required to accept a checkpoint.
        threshold: u8,
    },
}

impl WitnessState {
    /// What this state does and does not detect.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::None => {
                "no rollback protection: a service could serve you an older version of this Drop \
                 and nothing here would notice"
            }
            Self::LocalCheckpoint { .. } => {
                "local checkpoint: a version older than the one this device already saw is \
                 detected; a fork shown only to someone else is not"
            }
            Self::ApplicationOperated { .. } => {
                "application-operated witness: it detects accidental rollback but shares the \
                 service operator's trust boundary and is not independent evidence"
            }
            Self::SinglePinned { .. } => {
                "one pinned independent witness: rollback against its prior view is detectable; \
                 one operator can still withhold service or equivocate until gossip exposes it"
            }
            Self::IndependentQuorum { .. } => {
                "the pinned logs include this manifest. Retained checkpoints detect rollback; \
                 comparing signed roots across devices can expose disagreement between witness views"
            }
        }
    }
}

/// What the current capability may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityState {
    /// The named tier.
    pub tier: Tier,
    /// The exact rights.
    pub rights: Rights,
    /// The Drop's current expiry.
    pub expiry: Timestamp,
    /// The immutable boundary established at creation.
    pub absolute_max_expiry: Timestamp,
}

/// The complete security state of one open Drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityState {
    /// The algorithm suite in force.
    pub suite: Suite,
    /// How much the client trusts the code it runs.
    pub client_integrity: ClientIntegrity,
    /// How the client reaches the service.
    pub network: NetworkProfile,
    /// How the Shelf is recovered.
    pub shelf: ShelfProfile,
    /// Whether rollback is detectable.
    pub witness: WitnessState,
    /// How edits are attributed.
    pub attribution: AttributionMode,
    /// What this capability may do.
    pub authority: AuthorityState,
}

impl SecurityState {
    /// Builds the state for an open Drop.
    pub fn of(
        capability: &Capability,
        head: &fubix_proto::objects::HeadState,
        network: NetworkProfile,
        shelf: ShelfProfile,
        client_integrity: ClientIntegrity,
        witness: WitnessState,
    ) -> Self {
        Self {
            suite: capability.version.suite,
            client_integrity,
            network,
            shelf,
            witness,
            attribution: head.attribution,
            authority: AuthorityState {
                tier: capability.tier(),
                rights: capability.rights,
                expiry: head.expiry,
                absolute_max_expiry: head.absolute_max_expiry,
            },
        }
    }

    /// The panel, as label / value / consequence rows.
    pub fn rows(&self) -> Vec<StatusRow> {
        vec![
            StatusRow {
                label: "content",
                value: format!("encrypted before it leaves this device ({})", self.suite),
                detail: if self.suite.is_post_quantum() {
                    "grant delivery uses a post-quantum hybrid KEM; the service still sees the \
                     clear control anchor and can group ciphertexts belonging to one Drop"
                } else {
                    "grant delivery is classical; a future quantum adversary could open a \
                     captured grant envelope; the service sees the clear control anchor and can \
                     group ciphertexts belonging to one Drop"
                },
            },
            StatusRow {
                label: "client",
                value: match self.client_integrity {
                    ClientIntegrity::BrowserOrigin => "served by the application origin".into(),
                    ClientIntegrity::InstalledExtension => "installed browser extension".into(),
                    ClientIntegrity::SignedBundle => "installed signed bundle".into(),
                    ClientIntegrity::NativeUnverified => {
                        "native client; provenance unverified".into()
                    }
                    ClientIntegrity::SignedNative => "signed native client".into(),
                },
                detail: self.client_integrity.statement(),
            },
            StatusRow {
                label: "network",
                value: if self.network.hides_source_address() {
                    "the service does not see your address".into()
                } else {
                    "the service sees your address".into()
                },
                detail: self.network.statement(),
            },
            StatusRow {
                label: "shelf",
                value: match self.shelf {
                    ShelfProfile::Ephemeral => "none".into(),
                    ShelfProfile::LocalOnly => "this device only".into(),
                    ShelfProfile::Recoverable => "recoverable from your Recovery Key".into(),
                },
                detail: self.shelf.statement(),
            },
            StatusRow {
                label: "history",
                value: match self.witness {
                    WitnessState::None => "no rollback protection".into(),
                    WitnessState::LocalCheckpoint { generation, .. } => {
                        format!("local checkpoint at generation {generation}")
                    }
                    WitnessState::ApplicationOperated { tree_size } => {
                        format!("application witness at log size {tree_size}")
                    }
                    WitnessState::SinglePinned { tree_size } => {
                        format!("one pinned witness at log size {tree_size}")
                    }
                    WitnessState::IndependentQuorum {
                        tree_size,
                        operators,
                        threshold,
                    } => {
                        format!("{threshold}-of-{operators} witness quorum at log size {tree_size}")
                    }
                },
                detail: self.witness.statement(),
            },
            StatusRow {
                label: "attribution",
                value: self.attribution.to_string(),
                detail: self.attribution.evidentiary_meaning(),
            },
            StatusRow {
                label: "authority",
                value: format!("{} ({})", self.authority.tier, self.authority.rights),
                detail: "this is exactly what this link can do; a link cannot be upgraded",
            },
            StatusRow {
                label: "expiry clock",
                value: "service-enforced wall clock".into(),
                detail: "Grant and object wall-clock expiry assumes the storage service applies its current clock honestly; signatures authenticate the stated interval but do not prove real-world time",
            },
        ]
    }

    /// The statement that must always be visible and must never be dismissible.
    ///
    /// §5.1.3, §26.20, and conflict `C6`. Every competitor omits it. It is
    /// simultaneously the honest thing to say and the only defensible position:
    /// a web-delivered end-to-end encrypted application can be defeated by the
    /// party that serves it, and pretending otherwise is the one failure mode
    /// that no amount of cryptography repairs.
    pub const fn honesty_statement(&self) -> &'static str {
        match self.client_integrity {
            ClientIntegrity::InstalledExtension => {
                "The installed extension supplies the client code. Verify its publisher and release contents. The storage service sees connection times, object sizes, and shared Drop anchors. Recipients can retain copies."
            }
            ClientIntegrity::SignedNative => {
                "This client is a signed binary you can verify. The service still sees when you \
                 connect, how large your objects are, and which ciphertexts share a Drop anchor; \
                 anyone you share a link with keeps \
                 whatever they read. Deletion and expiry remove ciphertext from this service; \
                 they cannot reach copies that already left it."
            }
            ClientIntegrity::NativeUnverified => {
                "This native client is not delivered afresh by the service, but this build's \
                 provenance and update channel have not been independently verified. The service \
                 still sees when you connect, how large your objects are, and which ciphertexts \
                 share a Drop anchor; anyone you share \
                 a link with keeps whatever they read."
            }
            _ => {
                "This application is delivered by its own operator. An operator that is \
                 compromised or compelled can serve you code that reveals your keys, and no \
                 setting here prevents that. Use an independently obtained and verified native \
                 build if that matters. The \
                 service also sees when you connect, how large your objects are, and which \
                 ciphertexts share a Drop anchor; anyone \
                 you share a link with keeps whatever they read."
            }
        }
    }
}

/// One row of the security-state panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRow {
    /// The property being reported.
    pub label: &'static str,
    /// Its current value.
    pub value: String,
    /// What that value means, in plain language.
    pub detail: &'static str,
}

impl fmt::Display for StatusRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:<12} {}", self.label, self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::keys::DropSecrets;
    use fubix_proto::objects::HeadState;
    use fubix_proto::padding::Profile;
    use fubix_proto::suite::Version;
    use fubix_proto::time::{Duration, Lifetime};

    fn state(integrity: ClientIntegrity, network: NetworkProfile) -> SecurityState {
        let secrets = DropSecrets::generate().unwrap();
        let capability = Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let now = Timestamp::from_secs(1_700_000_000).coarse();
        let lifetime = Lifetime::new(now);
        let head = HeadState::initial(
            Version::CURRENT,
            lifetime,
            now.saturating_add(Duration::from_days(30)),
            AttributionMode::Audit,
            Profile::PowerOfTwo,
            fubix_proto::objects::GrantRecord::root(
                fubix_proto::crypto::SigningKey::from_seed(
                    &fubix_proto::crypto::SymmetricKey::new([1; 32]),
                )
                .verifying_key(),
                fubix_proto::crypto::SigningKey::from_seed(
                    &fubix_proto::crypto::SymmetricKey::new([2; 32]),
                )
                .verifying_key(),
                lifetime.absolute_max_expiry(),
            ),
        );
        SecurityState::of(
            &capability,
            &head,
            network,
            ShelfProfile::Recoverable,
            integrity,
            WitnessState::None,
        )
    }

    #[test]
    fn the_panel_reports_all_eight_properties() {
        let panel = state(ClientIntegrity::BrowserOrigin, NetworkProfile::Direct);
        let rows = panel.rows();
        assert_eq!(rows.len(), 8);
        let labels: Vec<&str> = rows.iter().map(|row| row.label).collect();
        for expected in [
            "content",
            "client",
            "network",
            "shelf",
            "history",
            "attribution",
            "authority",
            "expiry clock",
        ] {
            assert!(labels.contains(&expected), "missing {expected}");
        }
        assert!(rows.iter().all(|row| !row.detail.is_empty()));
    }

    /// §7: no profile may be represented by a generic "secure" label.
    #[test]
    fn no_row_claims_generic_security() {
        for integrity in [
            ClientIntegrity::BrowserOrigin,
            ClientIntegrity::SignedBundle,
            ClientIntegrity::NativeUnverified,
            ClientIntegrity::SignedNative,
        ] {
            for network in [NetworkProfile::Direct, NetworkProfile::Onion] {
                let panel = state(integrity, network);
                for row in panel.rows() {
                    let text = format!("{} {}", row.value, row.detail).to_lowercase();
                    assert!(!text.contains("secure"), "{}: {text}", row.label);
                    assert!(!text.contains("anonymous"), "{}: {text}", row.label);
                    assert!(!text.contains("guaranteed"), "{}: {text}", row.label);
                }
            }
        }
    }

    /// §5.1.3: the browser profile must say that it trusts its origin.
    #[test]
    fn the_browser_profile_states_that_it_trusts_the_origin() {
        let panel = state(ClientIntegrity::BrowserOrigin, NetworkProfile::Direct);
        assert!(!panel.client_integrity.resists_hostile_origin());
        assert!(panel.honesty_statement().contains("compelled"));
        assert!(panel.honesty_statement().contains("reveals your keys"));
    }

    #[test]
    fn the_native_profile_still_states_its_limits() {
        let panel = state(ClientIntegrity::NativeUnverified, NetworkProfile::Onion);
        assert!(!panel.client_integrity.resists_hostile_origin());
        let statement = panel.honesty_statement();
        assert!(statement.contains("provenance"));
        assert!(statement.contains("sees when you connect"));
    }

    #[test]
    fn network_rows_name_the_party_the_address_is_hidden_from() {
        let direct = state(ClientIntegrity::SignedNative, NetworkProfile::Direct);
        let onion = state(ClientIntegrity::SignedNative, NetworkProfile::Onion);
        let direct_row = direct
            .rows()
            .into_iter()
            .find(|row| row.label == "network")
            .unwrap();
        let onion_row = onion
            .rows()
            .into_iter()
            .find(|row| row.label == "network")
            .unwrap();
        assert!(direct_row.value.contains("sees your address"));
        assert!(onion_row.value.contains("does not see your address"));
        // §5.2.10: an onion claim must be qualified, not absolute.
        assert!(onion_row.detail.contains("local network"));
    }

    #[test]
    fn the_attribution_row_states_what_a_third_party_can_conclude() {
        let panel = state(ClientIntegrity::SignedNative, NetworkProfile::Onion);
        let row = panel
            .rows()
            .into_iter()
            .find(|row| row.label == "attribution")
            .unwrap();
        assert!(row.detail.contains("transferable"));
    }

    #[test]
    fn the_authority_row_states_exactly_what_the_link_can_do() {
        let panel = state(ClientIntegrity::SignedNative, NetworkProfile::Onion);
        let row = panel
            .rows()
            .into_iter()
            .find(|row| row.label == "authority")
            .unwrap();
        assert!(row.value.contains("control"));
        assert!(row.detail.contains("cannot be upgraded"));
    }

    #[test]
    fn the_content_row_discloses_within_drop_linkability() {
        let panel = state(ClientIntegrity::SignedNative, NetworkProfile::Onion);
        let row = panel
            .rows()
            .into_iter()
            .find(|row| row.label == "content")
            .unwrap();
        assert!(row.detail.contains("clear control anchor"));
        assert!(row.detail.contains("group ciphertexts"));
    }

    #[test]
    fn shelf_and_witness_profiles_state_their_limits() {
        assert!(ShelfProfile::Recoverable.recovers_from_root());
        assert!(!ShelfProfile::LocalOnly.recovers_from_root());
        assert!(ShelfProfile::Recoverable.statement().contains("group"));
        assert!(
            WitnessState::None
                .statement()
                .contains("nothing here would notice")
        );
        assert!(
            WitnessState::LocalCheckpoint {
                generation: 3,
                observed_at: Timestamp::EPOCH,
            }
            .statement()
            .contains("fork shown only to someone else")
        );
        assert!(
            WitnessState::ApplicationOperated { tree_size: 3 }
                .statement()
                .contains("not independent")
        );
        assert!(
            WitnessState::SinglePinned { tree_size: 3 }
                .statement()
                .contains("withhold")
        );
        assert!(
            WitnessState::IndependentQuorum {
                tree_size: 3,
                operators: 3,
                threshold: 2,
            }
            .statement()
            .contains("disagreement")
        );
    }
}
