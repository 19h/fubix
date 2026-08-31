//! The browser engine: protocol state, operations, and their rendering.
//!
//! Everything here runs inside WebAssembly. The host holds no key, parses no
//! protocol object, and makes no decision; it moves bytes to and from the
//! service and paints what this module renders.
//!
//! That is not a stylistic preference. §19.1 requires that the key origin load no
//! third-party code and that content never be rendered in a way that can execute;
//! keeping the entire protocol on this side of the boundary means the host can be
//! audited as a renderer rather than as a cryptographic implementation. It does
//! **not** make the browser profile safe against a hostile origin — §5.1.3 is
//! unambiguous that nothing does — and [`Engine::honesty_statement`] says so
//! wherever this engine runs.

use std::sync::Arc;

use fubix_client::drop::DropOptions;
use fubix_client::session::Clock;
use fubix_client::shelf::Shelf;
use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
use fubix_client::transport::Transport;
use fubix_client::{ClientError, Drop, RevisionView, Session, ShelfProfile};
use fubix_proto::capability::Capability;
use fubix_proto::crypto::SymmetricKey;
use fubix_proto::ids::DropScope;
use fubix_proto::keys::{DropSecrets, PersistenceLevel, PersonaKeys, RecoveryKey};
use fubix_proto::objects::{AttributionMode, Document, HeadState};
use fubix_proto::recovery;
use fubix_proto::sigil::Sigil;
use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};

use crate::driver::{Operation, StepTransport};
use crate::json::Json;

/// A protocol operation, as this engine runs it.
pub type EngineOperation = Operation<Result<OpOutput, ClientError>>;

/// What an operation produced.
#[derive(Debug)]
pub enum OpOutput {
    /// A Drop was created, opened, or edited.
    Drop(Box<DropSnapshot>),
    /// A Drop was removed from the service.
    Removed {
        /// Which Drop.
        scope: DropScope,
    },
    /// A Shelf was rebuilt from the Recovery Key.
    Recovered(Box<Shelf>),
    /// Catalog slots were published.
    Published {
        /// How many slots were written.
        slots: usize,
        /// The Shelf as it stands after publishing.
        shelf: Box<Shelf>,
    },
}

/// Everything the interface needs about one open Drop.
#[derive(Debug)]
pub struct DropSnapshot {
    /// The capability it was opened with.
    pub capability: Capability,
    /// The current Head.
    pub head: HeadState,
    /// Signed aggregate manifest digest for rollback checkpointing.
    pub head_manifest: fubix_proto::crypto::Digest,
    /// The reconstructed content, absent when the history has been purged.
    pub document: Option<Document>,
    /// The revision timeline.
    pub history: Vec<RevisionView>,
}

/// The browser engine.
pub struct Engine {
    origin: String,
    transport: Arc<StepTransport>,
    recovery: Option<RecoveryKey>,
    shelf: Shelf,
    now: Timestamp,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("origin", &self.origin)
            .field("has_recovery_key", &self.recovery.is_some())
            .field("drops", &self.shelf.len())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// Creates an engine for `origin`.
    pub fn new(origin: impl Into<String>, now: Timestamp) -> Self {
        let origin = origin.into();
        Self {
            transport: Arc::new(StepTransport::new(origin.clone())),
            origin,
            recovery: None,
            shelf: Shelf::ephemeral(),
            now,
        }
    }

    /// Updates the engine's clock.
    ///
    /// The host supplies the time because WebAssembly has no clock of its own.
    /// Assumption `A-08` already treats device time as untrusted, so nothing here
    /// depends on it being right: it is used to request an expiry, which the
    /// service clamps against its own clock, and to stamp a revision, which is
    /// labelled as client-asserted wherever it is shown.
    pub const fn set_time(&mut self, now: Timestamp) {
        self.now = now;
    }

    /// The engine's current time.
    pub const fn now(&self) -> Timestamp {
        self.now
    }

    /// The service origin.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether a Recovery Key has been supplied.
    pub const fn has_identity(&self) -> bool {
        self.recovery.is_some()
    }

    /// The Shelf.
    pub const fn shelf(&self) -> &Shelf {
        &self.shelf
    }

    /// Generates a Recovery Key and adopts the recoverable Shelf profile.
    pub fn generate_identity(&mut self) -> Result<String, ClientError> {
        let key = RecoveryKey::generate()?;
        let encoded = recovery::encode(&key);
        self.adopt(key);
        Ok(encoded)
    }

    /// Adopts an existing Recovery Key.
    pub fn import_identity(&mut self, text: &str) -> Result<(), ClientError> {
        let key =
            recovery::decode(text).map_err(|error| ClientError::Verification(error.to_string()))?;
        self.adopt(key);
        Ok(())
    }

    fn adopt(&mut self, key: RecoveryKey) {
        self.shelf = Shelf::recoverable(&key);
        self.recovery = Some(key);
    }

    /// Forgets the Recovery Key and everything derived from it.
    pub fn forget_identity(&mut self) {
        self.recovery = None;
        self.shelf = Shelf::ephemeral();
    }

    /// The Recovery Key in its checksummed form, for the reveal gate.
    pub fn recovery_text(&self) -> Option<String> {
        self.recovery.as_ref().map(recovery::encode_grouped)
    }

    /// A short local fingerprint of the Recovery Key.
    pub fn recovery_fingerprint(&self) -> Option<String> {
        self.recovery.as_ref().map(recovery::fingerprint)
    }

    /// The key under which local Shelf state is sealed for the host to store.
    fn state_key(&self) -> Option<SymmetricKey> {
        self.recovery
            .as_ref()
            .map(|key| PersistenceLevel::Reader.state_key(&key.roots().device_root))
    }

    /// Seals the Shelf so the host can persist it.
    ///
    /// The host stores ciphertext and nothing else. `localStorage` is readable by
    /// anything running in this origin, which under §5.1.3 already includes any
    /// code the origin chooses to serve — sealing it does not fix that, and is
    /// still worth doing for every other way a browser profile leaks.
    pub fn export_shelf(&self) -> Option<Vec<u8>> {
        let key = self.state_key()?;
        fubix_client::shelf::export(&self.shelf, &key).ok()
    }

    /// Restores a sealed Shelf. Fails closed on anything that does not open.
    pub fn import_shelf(&mut self, sealed: &[u8]) -> Result<(), ClientError> {
        let key = self.state_key().ok_or(ClientError::Unauthorized)?;
        let roots = self.recovery.as_ref().map(RecoveryKey::roots);
        self.shelf = fubix_client::shelf::import(sealed, &key, ShelfProfile::Recoverable, roots)?;
        Ok(())
    }

    fn session(&self) -> Session {
        Session::new(Arc::clone(&self.transport) as Arc<dyn Transport>)
            .with_clock(Clock::Fixed(self.now))
    }

    fn persona(&self, scope: DropScope) -> Result<PersonaKeys, ClientError> {
        match &self.recovery {
            Some(key) => Ok(key.roots().persona(scope)),
            None => PersonaKeys::generate().map_err(ClientError::from),
        }
    }

    /// Creates a Drop.
    pub fn create(
        &self,
        document: Document,
        lifetime: Duration,
        attribution: AttributionMode,
    ) -> Result<EngineOperation, ClientError> {
        let secrets = DropSecrets::generate()?;
        let persona = self.persona(secrets.scope)?;
        let session = self.session();
        let options = DropOptions {
            attribution,
            lifetime: lifetime.min(MAX_LIFETIME),
            ..DropOptions::default()
        };
        Ok(Operation::new(Arc::clone(&self.transport), async move {
            let drop = Drop::create(&session, secrets, persona, &document, options).await?;
            Ok(OpOutput::Drop(Box::new(snapshot(&drop)?)))
        }))
    }

    /// Opens a Drop from a link.
    pub fn open(&self, link: &str) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let persona = self.persona(capability.scope)?;
        let checkpoint = self
            .shelf
            .get(capability.scope)
            .and_then(|entry| entry.checkpoint.clone());
        let session = self.session();
        Ok(Operation::new(Arc::clone(&self.transport), async move {
            let drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
            Ok(OpOutput::Drop(Box::new(snapshot(&drop)?)))
        }))
    }

    /// Appends a revision.
    pub fn edit(&self, link: &str, document: Document) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let persona = self.persona(capability.scope)?;
        let checkpoint = self
            .shelf
            .get(capability.scope)
            .and_then(|entry| entry.checkpoint.clone());
        let session = self.session();
        Ok(Operation::new(Arc::clone(&self.transport), async move {
            let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
            drop.edit(&document).await?;
            Ok(OpOutput::Drop(Box::new(snapshot(&drop)?)))
        }))
    }

    /// Removes a Drop from the service.
    pub fn remove(&self, link: &str) -> Result<EngineOperation, ClientError> {
        let capability = Capability::parse(link)?;
        let scope = capability.scope;
        let persona = self.persona(scope)?;
        let checkpoint = self
            .shelf
            .get(scope)
            .and_then(|entry| entry.checkpoint.clone());
        let session = self.session();
        Ok(Operation::new(Arc::clone(&self.transport), async move {
            let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
            drop.delete().await?;
            Ok(OpOutput::Removed { scope })
        }))
    }

    /// Rebuilds the Shelf from the Recovery Key.
    pub fn recover_shelf(&self) -> Result<EngineOperation, ClientError> {
        let key = self.recovery.as_ref().ok_or(ClientError::Unauthorized)?;
        let recovery = RecoveryKey::from_secret(SymmetricKey::new(*key.expose()));
        let session = self.session();
        let now = self.now;
        Ok(Operation::new(Arc::clone(&self.transport), async move {
            let shelf = Shelf::recover(&session, &recovery, now)
                .await?
                .into_complete()?;
            Ok(OpOutput::Recovered(Box::new(shelf)))
        }))
    }

    /// Publishes changed catalog slots.
    ///
    /// The operation works on a clone and hands the result back, rather than
    /// borrowing the engine's own Shelf: a future that outlives a host call
    /// cannot hold a borrow, and taking the Shelf outright would leave the engine
    /// empty if the host abandoned the operation. Which slots are dirty is
    /// in-memory state, so it must travel with the clone — exporting and
    /// re-importing would silently publish nothing.
    pub fn publish_shelf(&self) -> Result<EngineOperation, ClientError> {
        if !self.has_identity() {
            return Err(ClientError::Unauthorized);
        }
        let mut shelf = self.shelf.clone();
        let session = self.session();
        Ok(Operation::new(Arc::clone(&self.transport), async move {
            let slots = shelf.publish(&session).await?;
            Ok(OpOutput::Published {
                slots,
                shelf: Box::new(shelf),
            })
        }))
    }

    /// Applies an operation's side effects to the engine's own state.
    ///
    /// Kept out of the operations themselves so that a future never borrows the
    /// engine, which is what allows an operation to outlive a host call.
    pub fn apply(&mut self, output: &OpOutput) -> Result<(), ClientError> {
        match output {
            OpOutput::Drop(snapshot) => {
                self.shelf.record(
                    &snapshot.capability,
                    &snapshot.head,
                    snapshot.head_manifest,
                    self.now,
                )?;
            }
            OpOutput::Removed { scope } => self.shelf.forget(*scope),
            OpOutput::Recovered(shelf) => {
                for entry in shelf.entries() {
                    self.shelf.merge_entry(entry.clone());
                }
            }
            OpOutput::Published { shelf, .. } => self.shelf = (**shelf).clone(),
        }
        Ok(())
    }

    /// Renders an operation's result for the host.
    pub fn render(&self, output: &OpOutput) -> String {
        let mut json = Json::new();
        json.object().field("state", "done");
        match output {
            OpOutput::Drop(snapshot) => {
                json.key("drop");
                self.render_drop(&mut json, snapshot);
            }
            OpOutput::Removed { scope } => {
                json.field("removed", &scope.to_base32());
            }
            OpOutput::Recovered(shelf) => {
                json.field_number("recovered", shelf.len() as u64);
                json.key("shelf");
                render_shelf(&mut json, shelf, self.now);
            }
            OpOutput::Published { slots, .. } => {
                json.field_number("published", *slots as u64);
            }
        }
        json.end_object();
        json.finish()
    }

    fn render_drop(&self, json: &mut Json, snapshot: &DropSnapshot) {
        json.object()
            .field("link", &snapshot.capability.to_link(&self.origin))
            .field(
                "readLink",
                &snapshot
                    .capability
                    .to_read_only(snapshot.head.key_epoch)
                    .map_or_else(
                        |_| String::new(),
                        |capability| capability.to_link(&self.origin),
                    ),
            )
            .field("scope", &snapshot.capability.scope.to_base32())
            .field("tier", snapshot.capability.tier().name())
            .field("rights", &snapshot.capability.rights.to_string())
            .field_number("generation", snapshot.head.generation)
            .field_number("expiry", snapshot.head.expiry.as_secs())
            .field_number("maximumExpiry", snapshot.head.absolute_max_expiry.as_secs())
            .field_bool("forked", snapshot.head.heads.len() > 1)
            .field("attribution", &snapshot.head.attribution.to_string());

        json.key("files").array();
        if let Some(document) = &snapshot.document {
            for file in &document.files {
                json.object()
                    .field("name", &file.name)
                    .field("kind", &file.kind.to_string())
                    .field_bool("renderable", file.kind.is_renderable())
                    .field_number("bytes", file.len() as u64)
                    .field_number("lines", file.line_count() as u64)
                    .field_option("text", file.as_text())
                    .end_object();
            }
        }
        json.end_array();
        json.field_option(
            "title",
            snapshot.document.as_ref().and_then(|d| d.title.as_deref()),
        );

        json.key("revisions").array();
        for view in &snapshot.history {
            render_revision(json, view);
        }
        json.end_array();

        json.key("security");
        self.render_security(json, snapshot);
        json.end_object();
    }

    fn render_security(&self, json: &mut Json, snapshot: &DropSnapshot) {
        let state = SecurityState::of(
            &snapshot.capability,
            &snapshot.head,
            fubix_client::NetworkProfile::Direct,
            self.shelf.profile(),
            // §5.1.3 and `R-CLIENT-01`: a browser client trusts the origin that
            // serves it, on every load. Nothing this engine does changes that,
            // and claiming otherwise would be the one lie that matters.
            ClientIntegrity::BrowserOrigin,
            self.shelf
                .get(snapshot.capability.scope)
                .and_then(|entry| entry.checkpoint.clone())
                .map_or(WitnessState::None, |checkpoint| {
                    WitnessState::LocalCheckpoint {
                        generation: checkpoint.generation,
                        observed_at: checkpoint.observed_at,
                    }
                }),
        );
        json.object().key("rows").array();
        for row in state.rows() {
            json.object()
                .field("label", row.label)
                .field("value", &row.value)
                .field("detail", row.detail)
                .end_object();
        }
        json.end_array();
        json.field("honesty", state.honesty_statement());
        json.end_object();
    }

    /// The Shelf, rendered for the host.
    pub fn shelf_json(&self) -> String {
        let mut json = Json::new();
        render_shelf(&mut json, &self.shelf, self.now);
        json.finish()
    }

    /// A link's authority, without contacting the service.
    pub fn capability_json(&self, link: &str) -> Result<String, ClientError> {
        let capability = Capability::parse(link)?;
        let sigil = self
            .persona(capability.scope)
            .map(|persona| Sigil::from_persona(persona.public()));
        let mut json = Json::new();
        json.object()
            .field("scope", &capability.scope.to_base32())
            .field("tier", capability.tier().name())
            .field("rights", &capability.rights.to_string())
            .field_bool("complete", capability.content.is_complete())
            .field("residualRisk", Capability::residual_risk());
        match sigil {
            Ok(sigil) => {
                json.key("sigil")
                    .object()
                    .field("label", &sigil.alias())
                    .field("short", &sigil.short_fingerprint())
                    .field("fingerprint", &sigil.fingerprint())
                    .key("grid")
                    .array();
                for row in sigil.identicon() {
                    json.array();
                    for cell in row {
                        json.boolean(cell);
                    }
                    json.end_array();
                }
                json.end_array();
                let [red, green, blue] = sigil.colour();
                json.field("colour", &format!("#{red:02x}{green:02x}{blue:02x}"));
                json.end_object();
            }
            Err(_) => {
                json.key("sigil").null();
            }
        }
        json.end_object();
        Ok(json.finish())
    }

    /// The identity panel: whether there is a Recovery Key, and its fingerprint.
    pub fn identity_json(&self) -> String {
        let mut json = Json::new();
        json.object()
            .field_bool("present", self.has_identity())
            .field_option("fingerprint", self.recovery_fingerprint().as_deref())
            .field("profile", profile_name(self.shelf.profile()))
            .field("profileStatement", self.shelf.profile().statement())
            .field_number("recoveryScanSize", Shelf::recovery_scan_size())
            .end_object();
        json.finish()
    }

    /// The statement that must always be visible in a browser client.
    pub const fn honesty_statement() -> &'static str {
        "This page is served by the same operator that stores your Drops. An operator that is \
         compromised or compelled can serve you code that reveals your keys, and nothing in this \
         page can prevent that — use an independently obtained and verified native build if that \
         matters. The service also \
         sees when you connect and how large your objects are, and anyone you share a link with \
         keeps whatever they read."
    }
}

fn render_revision(json: &mut Json, view: &RevisionView) {
    let audit = view.attribution == fubix_proto::objects::AttributionMode::Audit;
    json.object().field("hash", &view.hash.to_hex());
    if audit {
        json.key("sigil")
            .object()
            .field("label", &view.sigil.label())
            .field("alias", &view.sigil.alias())
            .field("fingerprint", &view.sigil.fingerprint())
            .key("grid")
            .array();
        for row in view.sigil.identicon() {
            json.array();
            for cell in row {
                json.boolean(cell);
            }
            json.end_array();
        }
        json.end_array();
        let [red, green, blue] = view.sigil.colour();
        json.field("colour", &format!("#{red:02x}{green:02x}{blue:02x}"))
            .end_object();
    } else {
        json.key("sigil").null();
    }
    json.field("attribution", &view.attribution.to_string())
        .field_number("clientTime", view.client_time().as_secs())
        .field_bool("attested", view.attested)
        .field_bool("head", view.is_head)
        .field_bool("merge", view.is_merge())
        .field_bool("hidden", view.hidden.is_some())
        .end_object();
}

fn snapshot(drop: &Drop<'_>) -> Result<DropSnapshot, ClientError> {
    Ok(DropSnapshot {
        capability: drop.capability().clone(),
        head: drop.head().clone(),
        head_manifest: drop.head_manifest()?,
        document: drop.document().ok(),
        history: drop.history(),
    })
}

fn render_shelf(json: &mut Json, shelf: &Shelf, now: Timestamp) {
    json.object()
        .field("profile", profile_name(shelf.profile()))
        .field("statement", shelf.profile().statement())
        .field_number("count", shelf.len() as u64)
        .key("drops")
        .array();
    for entry in shelf.entries() {
        json.object()
            .field("scope", &entry.scope.to_base32())
            .field_option("title", entry.title.as_deref())
            .field("rights", &entry.authority.rights.to_string())
            .field(
                "tier",
                fubix_proto::capability::Tier::of(entry.authority.rights).name(),
            )
            .field("link", &entry.authority.capability)
            .field_number("createdAt", entry.created_at.as_secs())
            .field_number("expiry", entry.expiry.as_secs())
            .field_number("maximumExpiry", entry.absolute_max_expiry.as_secs())
            .field_number("remaining", entry.time_remaining(now).as_secs())
            .end_object();
    }
    json.end_array().end_object();
}

const fn profile_name(profile: ShelfProfile) -> &'static str {
    match profile {
        ShelfProfile::Ephemeral => "ephemeral",
        ShelfProfile::LocalOnly => "local-only",
        ShelfProfile::Recoverable => "recoverable",
        _ => "unknown",
    }
}

/// Renders an error for the host.
pub fn render_error(error: &ClientError) -> String {
    let mut json = Json::new();
    json.object()
        .field("state", "error")
        .field("message", &error.to_string())
        .field_bool("retryable", error.is_retryable())
        .end_object();
    json.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::crypto::{Digest, SigningKey, SymmetricKey};
    use fubix_proto::ids::{DropScope, ROOT_GRANT_ID, RevisionId};
    use fubix_proto::objects::{AttributionMode, PayloadKind, Revision, RevisionBody};
    use fubix_proto::suite::Version;

    fn revision_view(attribution: AttributionMode) -> RevisionView {
        let persona = SigningKey::from_seed(&SymmetricKey::new([0x41; 32]));
        let body = RevisionBody {
            version: Version::CURRENT,
            revision_id: RevisionId::from_bytes([0x42; 16]),
            parents: Vec::new(),
            key_epoch: 0,
            selection_lineage: 0,
            grant_id: ROOT_GRANT_ID,
            scope: DropScope::from_bytes([0x43; 16]),
            grant_commitment: Digest::from_bytes([0x44; 32]),
            parent_manifest: Digest::from_bytes([0x45; 32]),
            parent_generation: 1,
            persona: persona.verifying_key(),
            alias_version: 1,
            client_time: Timestamp::from_secs(1),
            payload_kind: PayloadKind::Snapshot,
            payload: Vec::new(),
            attachments: Vec::new(),
        };
        let revision = if attribution == AttributionMode::Audit {
            Revision::sign(body, &persona)
        } else {
            Revision::unattributed(body)
        };
        RevisionView {
            hash: revision.hash(),
            sigil: Sigil::from_persona(revision.body.persona),
            revision,
            attribution,
            attested: true,
            hidden: None,
            is_head: true,
        }
    }

    #[test]
    fn history_uses_each_audit_revision_sigil_and_none_in_unattributed_mode() {
        let audit = revision_view(AttributionMode::Audit);
        let mut json = Json::new();
        render_revision(&mut json, &audit);
        let rendered = json.finish();
        assert!(rendered.contains(&format!(r#""label":"{}""#, audit.sigil.label())));
        assert!(rendered.contains(r#""grid":["#));

        let unattributed = revision_view(AttributionMode::Unattributed);
        let mut json = Json::new();
        render_revision(&mut json, &unattributed);
        let rendered = json.finish();
        assert!(rendered.contains(r#""sigil":null"#));
        assert!(!rendered.contains("fingerprint"));
    }
}
