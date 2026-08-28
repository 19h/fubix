# Integrated Review of the Two Colleague Deliverables and Consolidated Architecture v2

**Inputs reviewed**

1. `report.zip` → `report.md`
2. `umbra.tar.gz` → the `umbra/` specification and implementation workspace
3. The prior architecture produced in this conversation

**Review date:** 2026-08-27  
**Scope:** requirements, terminology, cryptographic construction, identity and recovery, revision semantics, delegation, metadata privacy, source anonymity, anti-abuse, client integrity, server implementation, operability, and truthfulness of product claims.

---

## 1. Executive determination

The first colleague’s prose report is a useful architectural review. Its strongest contribution is not a replacement design but a sharper statement of several failure modes that must become explicit requirements:

- URL-fragment leakage through history, synchronization, clipboard managers, and link-handling software;
- the distinction between content confidentiality, server-side authorization, participant attribution, and transferable authorship evidence;
- anonymous quota issuance and redemption;
- the inability of a browser-delivered cryptographic client to resist a malicious or compelled origin;
- the distinction between hiding a revision, purging a server object, and recalling plaintext already disclosed;
- the need to treat payment and quota issuance as identity-bearing metadata paths;
- the need for source-address protection through Tor or a non-colluding oblivious relay architecture rather than through a no-log statement alone.

Those elements should be incorporated.

The Umbra workspace contributes useful product terminology, interface direction, and several honest statements about residual metadata. It does **not** provide an acceptable protocol or implementation baseline. The repository’s claim that it is a “working v1” is falsified by direct execution: the browser entry graph contains syntax that is invalid JavaScript and cannot load. The Go blob-store tests pass, but the security-critical client is non-runnable. More importantly, even after syntax repair, its protocol violates central requirements:

- the 180-day limit is sliding and can be extended to approximately 359 days;
- expired records can be resurrected by a capability holder;
- edit history is a mutable array inside one replaceable ciphertext, not an append-only authenticated history;
- concurrent edits are last-writer-wins and silently lose branches;
- revision signatures are never verified and are not structurally verifiable by readers;
- hiding rewrites and erases a revision rather than appending a visibility event;
- delegation encrypts a JSON object but does not authenticate the purported grantor or obtain a delegate countersignature;
- the authority model does not meaningfully distinguish `edit` from `own`;
- its global Mark creates an identity-linkage surface contrary to the required per-Drop identity model;
- root-derived private keys are kept extractable in application state;
- fragment capabilities are retained in browser state and are not scrubbed from the URL;
- raw mutation bearer capabilities and opaque locators are exposed to conventional server logging surfaces.

**Disposition:**

- Treat `report.md` as a valuable threat-model and product-requirement input, subject to the corrections in §5.
- Treat Umbra’s documents as a source of selected terminology and UX concepts.
- Treat Umbra’s protocol and implementation as a throwaway exploratory prototype, not as a branch to harden incrementally.
- Preserve the prior capability-addressed architecture, while integrating the additions and corrections specified in §§7–18 below.

---

## 2. Review method and reproducible observations

### 2.1 Static inspection

Every document and source file in both workspaces was unpacked and inspected. Findings below cite paths and line ranges from the extracted workspaces.

### 2.2 Executed checks against Umbra

From the Umbra repository root:

```text
go test ./...
```

Result:

```text
?    github.com/umbra-drops/umbra/cmd/umbra       [no test files]
ok   github.com/umbra-drops/umbra/internal/httpapi
ok   github.com/umbra-drops/umbra/internal/store
```

```text
go vet ./...
```

Result: success.

Direct ES-module imports fail:

```text
web/src/encoding.js:21
  const out[] = [];
        ^^^
SyntaxError: Missing initializer in const declaration
```

```text
web/src/identicon.js:11
  const cells[] = [];
        ^^^^^
SyntaxError: Missing initializer in const declaration
```

```text
web/src/state.js:2
  type DropSecrets,
       ^^^^^^^^^^^
SyntaxError: Unexpected identifier 'DropSecrets'
```

These are not runtime edge cases. They prevent the browser application from parsing.

### 2.3 Expiry behavior test

A temporary test was injected into `internal/store`, executed, and removed. It verified both of the following current behaviors:

1. A record created at time \(t_0\) with a 180-day expiry can be updated at \(t_0+179\,\text{days}\) and assigned a new expiry at \(t_0+359\,\text{days}\).
2. A record whose stored expiry has passed can be updated and resurrected before `GET` or GC removes its metadata.

Both behaviors follow directly from `internal/store/store.go:60–69, 72–108`: expiry is clamped relative to the time of each `PUT`, and the update path neither preserves an immutable original maximum nor rejects an expired existing record.

---

## 3. Resolved terminology

The two colleague outputs contain useful but partially conflicting terminology. The consolidated vocabulary should be:

| Term | Consolidated meaning | Disposition of alternatives |
|---|---|---|
| **Drop** | One independently addressable encrypted text, code, Markdown, or bounded file object. | Adopted from both deliverables. |
| **Shelf** | The client-side collection of Drop descriptors, grants, checkpoints, and recovery metadata. | Preferred over *Vault* and *Satchel*. “Vault” suggests one stable server object; “Satchel” is less immediately intelligible. |
| **Recovery Key** | A randomly generated 256-bit client root encoded in a checksummed human-readable form. | Preferred over *Seed* and *Seal* to avoid wallet-specific semantics and claims of mnemonic compatibility. |
| **Persona** | A pseudonymous signing or authentication identity scoped to one Drop or explicit continuity group. | Replaces a global *Mark*. |
| **Sigil** | A deterministic local identicon and short alias derived from a Persona public value. | Adopted from both deliverables. |
| **Grant** | The cryptographic object delegating exact rights over a Drop or Shelf feed. | Protocol noun. |
| **Countersign** | The UX verb for accepting a Grant. | Retained as a product-language concept. |
| **Read capability** | Locator plus material needed to decrypt permitted Drop state. | Explicit authority tier. |
| **Edit capability** | Read authority plus narrowly scoped authorization to append or select revisions. | Explicit authority tier. |
| **Control capability** | Management authority for grants, rotation, expiry, visibility, and purge. | Explicit authority tier. |
| **Revision** | An immutable encrypted edit event with parent references. | Adopted. |
| **Head** | The encrypted, generation-controlled object selecting current revision head(s). | Required for concurrency and rollback semantics. |
| **Visibility event** | An immutable event hiding or restoring a revision in ordinary UI. | Replaces destructive history mutation. |
| **Purge** | A best-effort request to remove ciphertext from active server storage. | Distinct from hide and from cryptographic recall. |
| **Witness** | An independent append-only commitment service for rollback and split-view detection. | Retained from the prior architecture. |

The product should avoid a protocol-level **account** object. The interface may describe a user’s Shelf, but the server must not store a global user ID, global user public key, email, password verifier, account cookie, or table enumerating all Drops belonging to one identity.

---

## 4. High-level disposition matrix

| Contribution | Source | Decision | Integration rule |
|---|---|---|---|
| Drop terminology | Both | Adopt | Use consistently in protocol and UI. |
| Per-Drop Sigil | Both | Adopt | Derive from per-Drop Persona, never from a global identity. |
| Stable encrypted manifest | Umbra | Replace | Use only in a convenience profile; default recoverable mode uses sharded catalog or separated catalog service. |
| Client-only collection | Report A | Adopt as optional mode | It maximizes server unlinkability but does not satisfy clean-device recovery by itself. |
| Browser-history and sync leakage | Report A | Adopt | Add split-secret links, immediate fragment scrubbing, and explicit residual-risk text. |
| WebAuthn PRF local wrapping | Report A and Umbra docs | Adopt with limits | Local device wrapping only; never a server-visible login identifier. |
| Shared-read-key MAC for per-editor identity | Report A | Reject | Every reader could forge every editor. A deniable collaboration mode needs a formally specified participant-authentication protocol. |
| Public Persona signatures | Prior design and Umbra | Adopt only in audit mode | Keep signatures inside ciphertext; state clearly that they provide transferable pseudonymous evidence. |
| Content-independent server request signatures | Report A | Adopt with extension | Per-grant scoped keys, request nonce, operation, generation, ciphertext hash, and expiry bound. |
| Service-worker TOFU as origin resistance | Report A | Reject as sufficient | Service-worker update fetching is not self-authenticating against the origin. Use a signed native client or installed signed bundle for the hardened profile. |
| Isolated Web App | Report A | Optional | Useful installed/signed Chromium-specific profile; not a universal web solution. |
| Tor/onion | Both | Adopt | Source privacy profile; do not describe it as “no IP at any layer.” |
| OHTTP | Report A/prior design | Adopt where deployment fits | Requires relay/gateway non-collusion and does not itself hide request contents from the gateway/target. |
| Privacy Pass/blind quota tokens | Report A | Adopt | Separate issuance and redemption contexts and operators where practical. |
| Age/UCAN/Macaroons “wholesale” | Report A | Reject | Borrow concepts only. Use a purpose-built, versioned Grant schema based on standardized HPKE and canonical signed objects. |
| BIP-39 root | Both | Modify | A protocol-specific checksummed 256-bit encoding is preferable. If BIP-39 is retained, implement UTF-8 NFKD exactly and distinguish it from wallet seeds. |
| Global Bech32 Mark | Umbra | Reject | Creates cross-Drop linkage; the 64-byte payload also exceeds Bech32’s 90-character total limit. |
| Padmé padding | Report A | Adopt as optional balanced profile | Keep simple power-of-two classes as the lower-complexity implementation. |
| Mandatory hybrid PQ HPKE in v1 | Report A | Defer | ML-KEM is standardized, but HPKE PQ/hybrid integration remains an active Internet-Draft as of 2026-07-06. Preserve crypto agility and add a reviewed hybrid suite later. |
| Hidden revision as mutable tombstone | Umbra | Reject | Use immutable visibility events; purge is a distinct server operation. |
| No burn-on-GET | Both | Adopt | Link unfurlers and scanners make GET-triggered consumption unsafe. |
| “Operator-blind at rest; the network still exists” | Umbra | Adopt | Accurate short-form product language. |
| Dark editorial interface direction | Umbra | Adopt as design input | Does not affect protocol security; no remote fonts or assets. |

---

## 5. Review of the first colleague report

### 5.1 Material that should be integrated

#### 5.1.1 URL fragments are not a complete secret channel

`report.md:283–322` correctly elevates fragment persistence and browser-vendor synchronization to a first-class threat. The URI fragment is not sent in the initial HTTP request target, but it remains visible to the executing page, browser extensions, local history mechanisms, screenshots, clipboard managers, and software used to distribute the link.

The integrated design therefore adds two share modes:

**Single-channel convenience link**

```text
https://drop.example/#v1/<locator-and-read-key-capability>
```

**Split-secret link**

```text
URL fragment contains S1
separate channel contains S2
K_drop = HKDF-Expand(HKDF-Extract(domain, S1 || S2), scope, 32)
```

Neither the browser-history copy of the URL nor the second channel alone is sufficient to decrypt. The client must parse the fragment and immediately replace the visible URL with a secret-free route using `history.replaceState`. This prevents later ordinary navigation from retaining the fragment but cannot erase copies already synchronized, logged locally, copied, or captured.

#### 5.1.2 Authorization, attribution, and evidence are distinct

`report.md:103–110` correctly identifies that a server authorization signature over opaque ciphertext does not have the same meaning as a participant-facing signature over plaintext revision semantics. This separation should be preserved:

- **server authorization:** per-Drop or per-grant request signature over opaque state transition data;
- **audit attribution:** per-Drop Persona signature inside the encrypted revision;
- **deniable participant authentication:** a separate protocol mode that does not use ordinary externally verifiable revision signatures.

The report’s proposed shared-read-key MAC is not sufficient for per-editor attribution; that correction is in §5.2.2.

#### 5.1.3 Active origin compromise is central

`report.md:140–150` correctly identifies the principal active-server failure: the origin that serves the browser client can selectively supply code that exports fragments, root material, or plaintext. CSP, SRI, non-extractable keys, and service workers can reduce unrelated injection or supply-chain failures but do not make a hostile top-level origin trustworthy.

The integrated architecture now defines client-integrity profiles explicitly:

1. **Ordinary browser client:** trusts the application origin for each loaded release.
2. **Installed signed web bundle / Isolated Web App:** improved code integrity where supported, but platform-specific.
3. **Signed reproducible native client:** required for the strongest active-origin threat model.

#### 5.1.4 No-log policy versus source anonymity

`report.md:118–124` correctly separates operator logging policy from architectural source-address separation. The consolidated design retains:

- onion service support as a first-class endpoint;
- optional OHTTP relay/gateway deployment;
- explicit non-collusion assumptions;
- no direct claim of anonymity for ordinary HTTPS access;
- separate audits of application, proxy, host, storage, provider, DNS, crash, and support-system metadata.

#### 5.1.5 Anonymous quota and payment tokens

`report.md:272–279` adds a necessary viability requirement. A content-blind anonymous write service otherwise exposes an inexpensive storage and bandwidth primitive. The integrated design adds:

- one-use Privacy Pass or blind prepaid capacity tokens;
- optional bounded proof of work for free creation;
- fixed maximum object sizes and revision counts;
- absolute expiry;
- report-by-capability or report-by-locator disablement without public enumeration;
- separation of token issuance and redemption contexts;
- explicit treatment of payment records as an external identity path.

#### 5.1.6 Link scanners and burn-after-read

`report.md:311` and Umbra’s open questions correctly reject implicit consumption on a simple GET. A scanner, messenger preview, browser safety service, or accidental prefetch can otherwise consume the object. If one-read semantics are ever added, consumption must occur only after client decryption and an explicit, separately authorized consume request.

#### 5.1.7 User-interface honesty

`report.md:354–365` correctly requires the interface to expose the actual authority and residual risk rather than presenting one generic lock icon. This becomes a permanent security-state panel showing:

- content encryption state;
- client integrity profile;
- source-network profile;
- catalog-recovery profile;
- rollback-witness state;
- edit-attribution mode;
- exact authority of the current capability.

### 5.2 Corrections required before adoption

#### 5.2.1 Nostr primitive

`report.md:187` describes Nostr as “Ed25519/secp256k1.” NIP-01 specifies Schnorr signatures over `secp256k1`, not Ed25519. Nostr remains useful prior art for a key-held identity and Bech32-family display encodings, but it is not a direct primitive template for this protocol.

#### 5.2.2 Shared read-key MAC does not identify an editor

`report.md:109` proposes a MAC keyed by the Drop’s shared read key and simultaneously notes that any reader can forge it. That construction can provide group-membership authentication only in the weak sense that some holder of the shared key produced the tag. It cannot distinguish Alice from Bob when both possess the same key, and it cannot safely drive per-editor Sigils.

OTR’s deniability properties arise from a complete pairwise protocol, including authenticated key exchange, per-session keys, key disclosure timing, and transcript forgeability. They do not reduce to “all readers share one MAC key.” An asynchronous multi-editor Drop needs one of the following explicit modes:

- **audit mode:** per-Drop Persona signatures, transferable to third parties;
- **deniable mode:** a separately specified pairwise or group deniable authenticated protocol, with no claim of ordinary public per-editor proof;
- **group-ambiguous mode:** a shared MAC, explicitly described as proving only that an authorized reader produced the event.

The default should be audit mode unless the deniable protocol has undergone dedicated formal analysis and external review.

#### 5.2.3 Sequence checking is not rollback defense

`report.md:138` calls a server-enforced sequence check a rollback defense, while `report.md:242–252` later correctly states that a malicious server can withhold a valid tip or fork clients. The latter statement is correct.

A generation or sequence field provides:

- optimistic concurrency control;
- rejection of stale writes by an honest server;
- detection of internal reordering or gaps when the client has a newer checkpoint.

It does **not** allow a clean client with no checkpoint to distinguish the latest valid state from an older valid state. That requires local checkpoints, gossip, or an independent append-only witness.

#### 5.2.4 Service-worker pinning is not sufficient against the origin

`report.md:148` presents service-worker TOFU as a practical origin-resistance measure. A service worker can protect cached application resources after a trustworthy initial installation, but its own update fetch is performed without routing through the active service worker. The origin remains able to provide a replacement worker according to the browser update process. A service worker is therefore persistence and offline infrastructure, not an independent root of trust against the origin.

#### 5.2.5 Tor Browser Safest does not merely disable WASM

`report.md:62, 320` assumes a JavaScript/asm.js fallback is enough for Tor Browser’s Safest level. Tor Browser’s Safest profile disables JavaScript by default. A JavaScript-only browser client cannot be fully functional at that level. The correct requirement is:

- browser client supports Tor Browser at Standard or a documented customized profile;
- hardened users can use a signed native/CLI client through Tor;
- a static offline decryptor may be supplied, but it cannot provide the full interactive application without executable code.

#### 5.2.6 “Adopt age/UCAN/Macaroons wholesale” is not justified

`report.md:188–190` overstates the fit of these systems.

- **age** is a file-encryption format and recipient-stanza model, not a complete countersigned, revocable, rights-scoped grant protocol.
- **UCAN** typically uses signed capability chains and decentralized identifiers, which can create persistent linkage and transferable evidence.
- **Macaroons** are bearer credentials with caveats; they do not by themselves provide recipient-confidential Grant delivery, countersigned acceptance, or per-recipient revocation.

The correct integration is conceptual: attenuated capabilities, explicit caveats, and recipient-wrapped key material. The actual Grant must be a purpose-built, versioned, deterministic object using standardized HPKE and signatures only where their evidence properties are desired.

#### 5.2.7 BIP-39 and Bech32m should not be protocol defaults without constraints

BIP-39 specifies mnemonic generation for deterministic wallets and requires UTF-8 NFKD normalization of both mnemonic and passphrase. A protocol-specific checksummed encoding avoids accidental wallet-seed handling, wallet-import attempts, and semantic dependence on BIP-39’s PBKDF2 parameters.

Bech32/Bech32m also imposes a 90-character total limit. It is suitable for short keys and fingerprints, not arbitrary multi-key identity packages. Long capability packages should use base64url, UR, QR framing, or a compact binary envelope rather than silently exceeding the encoding’s specification.

#### 5.2.8 Mandatory PQ-hybrid HPKE should not block v1

ML-KEM is standardized in FIPS 203. However, the IETF integration of post-quantum and hybrid KEMs into HPKE remains an active Internet-Draft (`draft-ietf-hpke-pq-05`, dated 2026-07-06). The protocol should have explicit algorithm identifiers and migration support from v1, but mandatory browser-side hybrid HPKE should wait for a reviewed construction, stable interoperability profile, and audited implementation.

#### 5.2.9 No-server catalog cannot be the only default

`report.md:99` recommends a client-only Shelf by default. That is the strongest at-rest unlinkability profile, but it does not satisfy the user’s explicit requirement that the Recovery Key reconstruct the user’s Drop collection after local state is wiped.

The integrated product therefore exposes three distinct modes:

1. **Ephemeral Drop:** no Shelf and no server recovery.
2. **Local-only Shelf:** maximum catalog privacy; recovery requires an exported encrypted package.
3. **Recoverable Shelf:** root-key recovery from a sharded or oblivious catalog, with its metadata tradeoff displayed.

The product’s ordinary managed mode should be Recoverable Shelf because recovery is an explicit core requirement. Local-only remains an expert privacy profile.

#### 5.2.10 Absolute wording about onion access must be narrowed

`report.md:122` says an onion service yields “no IP at any layer.” The destination service does not receive the client’s source IP through an onion connection, but the client’s local network and Tor guard relationship remain metadata, and a sufficiently broad traffic observer may attempt correlation. The exact claim must identify the party from which the IP is hidden.

---

## 6. Review of the Umbra workspace

### 6.1 Useful contributions to retain

Umbra contains several product-level ideas that fit the consolidated design:

- **Drop** and **Sigil** are strong terms (`docs/01-TERMINOLOGY.md`).
- The interface direction is restrained, local-font-only, and avoids remote visual assets (`DESIGN.md`).
- It explicitly states “operator-blind at rest” rather than claiming absolute anonymity (`README.md:13–17`; `docs/00-DECOMPOSITION.md:80–94`).
- It permits creating an ephemeral Drop without first creating a root identity (`docs/07-ARCHITECTURE.md:33–42`).
- It recognizes the encrypted-catalog versus traffic-analysis distinction (`docs/00-DECOMPOSITION.md:42–61`).
- It correctly makes the Sigil per-Drop rather than global (`docs/06-DESIGN_ISSUES.md`, I10).
- It rejects public indexing, third-party content, and burn-on-GET (`docs/02-REQUIREMENTS.md`; `docs/11-OPEN_QUESTIONS.md`).
- It distinguishes operational logging policy from content encryption and acknowledges that the JavaScript bundle crosses the trust boundary (`docs/07-ARCHITECTURE.md:21–31`).
- It includes explicit expiry buckets and bounded object sizes, which are valuable for both usability and cost.

These ideas should be retained independently of Umbra’s protocol.

### 6.2 Implementation and protocol findings

#### 6.2.1 P0 — browser client is not executable

Evidence:

- `web/src/encoding.js:21`: `const out[] = [];`
- `web/src/encoding.js:55`: `concat(...parts[])`
- `web/src/identicon.js:11`: `const cells[] = [];`
- `web/src/state.js:2–3`: TypeScript `type` imports in a `.js` module
- `web/src/state.js:34`: `new Set<() => void>()`

Direct Node ES-module imports fail at parse time. Since the browser code performs encryption, decryption, key derivation, revision management, and grants, passing Go backend tests does not establish a working system. `README.md:11` must not claim a working v1.

#### 6.2.2 P0 — lifetime cap is sliding, not absolute

Evidence:

- `internal/store/store.go:60–69`: maximum is recomputed as `now + 180 days` for every `PUT`.
- `internal/store/store.go:88–99`: an existing record’s expiry is replaced with the newly clamped value.
- `web/src/state.js:206–207`: editing computes expiry from current time plus selected duration.

Consequence:

\[
(t_0 + 179\,\mathrm d) + 180\,\mathrm d = t_0 + 359\,\mathrm d
\]

This directly violates the project requirement that the maximum lifetime of an entry be bounded independently of repeated editing.

Required replacement:

```text
created_at_bucket
absolute_max_expiry = created_at + MAX_LIFETIME
requested_expiry <= absolute_max_expiry
```

Use a fixed protocol cap of **180 days = 15,552,000 s** or a rigorously defined calendar `P6M`; do not mix the two interpretations. The consolidated design uses the fixed 180-day cap for deterministic cross-platform enforcement.

#### 6.2.3 P0 — expired objects can be resurrected

`Store.Put` reads existing metadata and checks only the capability hash. It does not reject the update when `now >= m.Expiry`. An expired record therefore remains mutable until some `GET`, `DELETE`, or GC path first removes it.

Required behavior:

- every mutation checks expiry before authorization and state transition;
- expired state produces the same external response as missing state;
- a compact tombstone prevents the same locator from being recreated until its immutable maximum-lifetime boundary has passed.

#### 6.2.4 P0 — revision history is replaceable, not append-only

`web/src/state.js:176–218` clones the decrypted envelope, mutates its `revisions` array, encrypts the whole envelope, and overwrites the same server blob. Any holder of the mutation capability can:

- remove revisions;
- rewrite bodies;
- change timestamps;
- reorder entries;
- replace authorship fields;
- fabricate arbitrary prior history.

There is no independent immutable revision object, authenticated parent relation, or server-side append rule. This does not satisfy a tamper-evident edit log.

#### 6.2.5 P0 — no concurrency control

The server accepts a mutation capability and replaces the blob without an expected generation or Head hash. Two editors loading generation \(g\) can both write; whichever request arrives last silently destroys the other edit.

Required replacement:

```text
CAS(expected_generation, new_generation, new_head_hash, signed_request)
```

Concurrent valid edits become distinct revision branches. The client either displays multiple Heads or creates a merge revision referencing both parents.

#### 6.2.6 P0 — hiding destructively rewrites history

`web/src/state.js:181–184` sets `hidden=true` and empties the body inside the mutable array. No immutable visibility event is appended. The operation can neither prove what state existed before hiding nor distinguish legitimate hiding from history manipulation.

Additionally, `next.rev` is incremented only in the ordinary edit branch (`state.js:202`), so a hide can rewrite the ciphertext without advancing the envelope revision counter used in AAD.

Required replacement:

- revision objects remain immutable;
- `VisibilityEvent(target_revision, hidden, audience, actor, parent_event)` is appended;
- purge is a separate server deletion operation;
- new recipients may be denied old epoch keys, but prior readers retain anything already received.

#### 6.2.7 P0 — the advertised non-shrinking bucket rule is not implemented

`docs/07-ARCHITECTURE.md:54–58` says editing and hiding re-pad to at least the previous bucket. `web/src/state.js:204` hard-codes `floor = 0`. Hiding or shortening content can therefore reduce the ciphertext bucket and disclose that a substantial deletion occurred.

#### 6.2.8 P0 — revision signatures are never verified

The repository contains calls to `crypto.subtle.sign` but no call to `crypto.subtle.verify`. `openDrop` at `web/src/crypto.js:176–180` checks only AEAD validity and envelope type/version.

Even if verification were added, a revision stores a Sigil string and signature but not the author’s Persona public key or an authenticated mapping from Sigil to key. Readers cannot reconstruct the signing key from the Drop’s read capability. The signature is therefore structurally unverifiable by the intended audience.

#### 6.2.9 P0 — revision signature scope is incomplete

`web/src/crypto.js:204–216` signs:

- locator;
- revision integer;
- parent integer;
- timestamp;
- Sigil bytes;
- body hash.

It does not cover:

- title;
- language;
- hidden state;
- envelope generation;
- key epoch;
- expiry;
- revision-set membership;
- grant or authority context.

A mutation-capability holder can alter these fields without invalidating the signature.

The null-parent sentinel uses `Number.MAX_SAFE_INTEGER`, not a typed protocol constant such as a canonical null field or `2^64−1`, creating needless serialization ambiguity.

#### 6.2.10 P0 — unauthenticated delegation

`web/src/crypto.js:219–265` performs ephemeral X25519, HKDF, and AES-GCM encryption. It does not authenticate the sender. The `from` value is merely JSON supplied by the party creating the grant (`web/src/state.js:263, 288`). Anyone can encrypt a grant to a recipient and claim any Mark as sender.

A valid Grant requires at least:

- a one-time invitation or recipient key;
- deterministic canonical Grant object;
- grant ID;
- target scope;
- exact rights bitmap;
- validity interval;
- parent grant and delegation depth;
- content/key epoch;
- grantor’s scoped signature in audit mode;
- delegate acceptance signature;
- server authorization key bound to the grant;
- revocation state.

#### 6.2.11 P0 — Vault read Grant is unusable

`web/src/state.js:255–264` omits both the Vault encryption key and capability for `policy === "read"`. The recipient receives a locator but no key with which to decrypt the Vault. The Grant cannot provide read access.

#### 6.2.12 P0 — `edit` and `own` are not distinct cryptographic authorities

For Drop grants, every policy other than `read` receives the same mutation capability (`web/src/state.js:280–289`). There is no separate management key, no grant-management right, and no server policy differentiating append, Head selection, hide, expiry, delegation, and deletion.

The consolidated design requires independent authority domains and an explicit rights bitmap.

#### 6.2.13 P0 — no delegate countersignature

`acceptGrant` decrypts and stores the object (`web/src/state.js:293–320`). It does not sign acceptance or produce a jointly authenticated Grant record. The product term “Countersign” is therefore not implemented cryptographically.

#### 6.2.14 P1 — global Mark undermines the scoped-identity goal

`web/src/crypto.js:81–95` derives one Ed25519 key and one X25519 key from the root and publishes both as a global Mark. Reusing that Mark for grants creates a stable cross-Drop contact identity.

The correct pattern is:

- one-time invitation keys for unsolicited Grant delivery;
- pairwise contact identities where persistent contact is desired;
- per-Drop Persona keys for revision attribution;
- explicit opt-in continuity groups when the user wants recognizability across selected Drops.

#### 6.2.15 P1 — Mark encoding violates Bech32’s length limit

The Mark concatenates 64 bytes of key material (`crypto.js:91–94`). Bech32 converts 512 bits into:

\[
\left\lceil \frac{512}{5} \right\rceil = 103
\]

data characters. With HRP `umbra` (5 characters), separator (1), and checksum (6), total length is:

\[
5 + 1 + 103 + 6 = 115\ \text{characters}
\]

Bech32’s specified maximum is 90 characters. This Mark is non-conforming even before considering whether the combined keys should be globally linkable.

#### 6.2.16 P1 — BIP-39 implementation omits required normalization

`web/src/bip39.js:50–55` lowercases and normalizes whitespace but does not apply UTF-8 NFKD to the mnemonic or passphrase. BIP-39 requires NFKD for both. This causes interoperability and recovery failures for non-ASCII or canonically equivalent inputs.

The stronger correction is to define a protocol-specific root encoding rather than claim BIP-39 compatibility.

#### 6.2.17 P1 — root and private keys remain extractable in application state

`identityFromSeal` returns the mnemonic, master key, and private key objects into `app.id` (`crypto.js:81–95`; `state.js:84–88`). X25519 and Ed25519 private keys are imported with `extractable: true` (`crypto.js:66, 74`).

This maximizes damage from same-origin script compromise and makes direct key export possible. The consolidated design instead persists only a least-authority device grant or an encrypted Recovery Key wrapper. Mutation and delegation authority should require explicit device authorization or Recovery Key re-entry according to policy.

Non-extractability does not defeat hostile same-origin code, because such code can still invoke permitted operations. It only reduces direct export and some offline profile-theft scenarios.

#### 6.2.18 P1 — fragment and capability persistence are unsafe

`web/src/state.js:52–74` parses the fragment and later reconstructs it through history APIs; it never immediately scrubs the secret. `state.js:147–149` stores the raw mutation capability and read key in `sessionStorage`.

Required behavior:

- parse once;
- validate;
- hold in protected process memory;
- immediately replace the visible URL with a fragment-free route;
- persist only after explicit user action and only inside encrypted local state;
- support a no-persistence mode;
- never store a Control capability merely to permit ordinary reading.

#### 6.2.19 P1 — corrupted Vault state fails open to an empty Vault

`web/src/state.js:89–99` catches every Vault decryption or parse failure, reports an error, and initializes an empty Vault. A subsequent save can overwrite the still-recoverable ciphertext with empty state.

Cryptographic state must fail closed:

- distinguish missing from present-but-invalid;
- retain the invalid ciphertext;
- block writes until the user exports it or explicitly starts a new Shelf;
- provide recovery diagnostics without revealing key-verification information to the server.

#### 6.2.20 P1 — raw bearer mutation capability is repeatedly disclosed to the server

`web/src/api.js` transmits `X-Umbra-Cap` on every mutation. Although the server normally hashes and discards it, a malicious or prospectively compelled server can record the raw capability and obtain future edit/delete authority.

The consolidated design uses scoped request signatures:

```text
Sign(sk_grant_api,
     version || operation || locator || expected_generation ||
     request_nonce || body_hash || requested_expiry)
```

The server stores only the corresponding per-Drop or per-grant public key and revocation state. This still permits a malicious server to deny or replay service but does not hand it a reusable private bearer secret during normal operation.

#### 6.2.21 P1 — locators occupy paths and conventional log fields

Umbra uses `/v1/b/:locator` and `/d/:locator` (`docs/08-PROTOCOL.md`; `web/src/api.js`). Paths are routinely captured by reverse proxies, WAFs, traces, server errors, browser history, and support tooling. A locator is not a decryption key, but it is a stable access and existence handle.

Use generic POST endpoints with locators in padded bodies, while separately ensuring request-body logging is disabled. This does not eliminate observation by the running service; it reduces accidental retention in conventional path logs.

#### 6.2.22 P1 — existence and authorization oracles

The server exposes:

- `200` for an existing object;
- `404` for missing/expired;
- `403` for an incorrect mutation capability;
- `HEAD` with the same existence status as GET.

An attacker can test locator existence and distinguish an existing object with wrong authority from a missing object. The consolidated protocol should return uniform externally observable responses for missing, expired, deleted, and unauthorized mutation attempts, subject to a carefully designed authenticated local error channel where needed.

#### 6.2.23 P1 — exact filesystem times remain metadata

The docs discuss hour-rounded creation time, but the filesystem records exact mtime/ctime for blob and metadata files. Backups, snapshots, host forensics, and storage-provider metadata can therefore expose exact creation and update timing even when the JSON field is rounded.

A metadata claim must include the underlying storage layer. Possible controls include append-only packed segments with bucketed flushes, explicit timestamp normalization where supported, encrypted object stores whose visible object mutation cadence is batched, and strict backup-retention policy. None removes live timing from the process itself.

#### 6.2.24 P1 — storage update is not transactionally durable

`store.go:111–134` writes temporary blob and metadata files, renames the blob first, then renames metadata. There is no directory `fsync`, no file `fsync`, and no journal tying the two records together. A crash can leave new ciphertext with old metadata, or an orphaned temporary file.

A production store requires an atomic record format or transactional database/object-store semantics, plus startup consistency repair and crash-injection testing.

#### 6.2.25 P1 — global mutex and O(N) GC

`Store` uses one process-wide mutex for all reads, writes, deletes, and GC. GC scans every metadata file while holding that mutex (`store.go:194–218`). This serializes unrelated Drops and allows GC latency to block the entire API.

Use sharded locks or a transactional key-value store, and maintain an expiry index or timing wheel rather than scanning all records under a global lock.

#### 6.2.26 P1 — no HTTP server timeouts or admission control

`cmd/umbra/main.go:39` uses bare `http.ListenAndServe` without read-header, read-body, write, or idle timeouts. There is no rate limit, anonymous quota token, connection limit, or proof-of-work gate. The implementation is therefore exposed to inexpensive resource exhaustion independently of cryptographic correctness.

#### 6.2.27 P1 — CSP contradicts the UI implementation

The server sends `style-src 'self'` without `'unsafe-inline'` (`internal/httpapi/httpapi.go:49–50`), while `web/src/ui.js` constructs at least 21 inline `style` attributes. Conforming browsers block those inline declarations under that CSP. The current interface would remain broken even after syntax repair.

Move all styling to class names in the local stylesheet; do not relax CSP to permit arbitrary inline style.

#### 6.2.28 P1 — signed-client and release-transparency claims are unimplemented

`docs/10-OPERATIONS.md:46–54` refers to publishing signed `release.json`; the repository contains no such release manifest, verification path, trust roots, reproducible-build procedure, or gossip mechanism. Documentation of a future control is not implementation.

#### 6.2.29 P2 — Drop/Shelf updates are not atomic

`publishDrop` writes the Drop first and then writes the Vault descriptor (`state.js:118–150`). If the Vault write fails, the Drop exists but the function throws before returning the link, leaving an orphan from the user’s perspective. Retrying can create another Drop.

Use a client transaction journal with stable operation IDs and repairable phases. The server need not learn the relation, but the client must be able to resume or expose the orphan link.

#### 6.2.30 P2 — read-only Drops cannot be saved to the Vault

`saveExistingToVault` requires a mutation capability (`state.js:233–249`). A recipient possessing a valid read capability but no edit capability cannot add the Drop to their own Vault, contradicting ordinary Shelf semantics.

A Shelf descriptor should store whatever authority the user actually has. Read-only entries must be first-class.

#### 6.2.31 P2 — imported Grant expiry is fabricated

`acceptGrant` sets a Drop expiry to `now + 180 days` (`state.js:296–304`) instead of receiving and authenticating the actual immutable expiry. The local Shelf can therefore display a false availability horizon.

#### 6.2.32 P2 — no browser, crypto, or protocol tests

The Go tests cover basic storage and HTTP behavior. There are no tests for:

- key derivation vectors;
- BIP-39 normalization;
- Bech32 limits;
- AEAD AAD binding;
- revision signing/verification;
- grant authentication;
- browser URL handling;
- concurrency;
- rollback;
- CSP behavior;
- capability attenuation;
- expiry invariants.

The passing Go test suite should not be presented as protocol validation.

---

## 7. Consolidated product profiles

The core contradictions are resolved by making privacy and recovery modes explicit rather than implying one configuration satisfies every property.

### 7.1 Profile E — Ephemeral Drop

- No Recovery Key required.
- Random independent Read/Edit/Control capabilities.
- No server catalog.
- The link or exported descriptor is the only recovery material.
- Maximum at-rest unlinkability between Drops.
- Loss of all capabilities is final.

### 7.2 Profile L — Local-only Shelf

- Recovery Key may protect a local encrypted Shelf.
- No catalog record exists on the service.
- Clean-device recovery requires an exported encrypted recovery package.
- Strongest catalog privacy at the service.
- Best for users who accept explicit backup responsibility.

### 7.3 Profile R — Recoverable Shelf

- Random 256-bit Recovery Key.
- Encrypted, bounded, epoch-sharded catalog or a dedicated catalog service.
- Clean-device recovery from the Recovery Key alone.
- Server learns some recovery access pattern unless PIR/ORAM/download-all is used.
- Default managed mode because clean-device recovery is an explicit requirement.

### 7.4 Profile H — Hardened

Adds to R or L:

- signed reproducible native client or supported installed signed bundle;
- Tor/onion or non-colluding oblivious relay;
- separated catalog, blob, token issuer, and witness operators;
- PIR/ORAM or download-all catalog shard where justified;
- fixed request/response padding and optional cover schedule;
- multiple independent consistency witnesses.

No profile should be represented by a generic “secure” label. The interface names the exact profile and remaining assumptions.

---

## 8. Consolidated key hierarchy

Generate:

\[
R \xleftarrow{\$} \{0,1\}^{256}
\]

where \(R\) is the Recovery Key.

```text
PRK = HKDF-Extract(
    salt = "drop-root-v2",
    IKM  = R
)

K_catalog      = HKDF-Expand(PRK, "catalog-aead-v2", 32)
K_locator      = HKDF-Expand(PRK, "catalog-locator-v2", 32)
K_persona_root = HKDF-Expand(PRK, "persona-root-v2", 32)
K_device_root  = HKDF-Expand(PRK, "device-grants-v2", 32)
K_check        = HKDF-Expand(PRK, "recovery-check-v2", 32)
```

Rules:

1. \(R\) is never transmitted.
2. \(R\) never appears in a shared Drop URL.
3. \(R\) is never a direct encryption, MAC, or signing key.
4. No hash or public key derived globally from \(R\) is sent to the server by default.
5. Every Drop receives independent random content and authorization material.
6. Every protocol object includes a version and algorithm-suite identifier in authenticated data.
7. Recovery input is checksummed locally before network access.
8. A user-created phrase may wrap \(R\) locally through Argon2id but does not replace the random root.

### 8.1 Recovery-Key encoding

Preferred:

- a protocol-specific 32-byte payload;
- explicit version;
- strong checksum;
- human-readable word encoding and QR/UR form;
- no compatibility claim with cryptocurrency wallets;
- optional offline Shamir split for recovery trustees.

If a BIP-39 representation is retained for UI familiarity, it must implement UTF-8 NFKD exactly and be domain-separated immediately after seed derivation. The UI must state that it is not a wallet seed and must never suggest importing it into wallet software.

---

## 9. Local device persistence

The safest ordinary persisted object is a **least-authority device grant**, not the root itself.

Example device rights:

```text
CATALOG_READ
SELECTED_DROP_READ
OPTIONAL_SELECTED_DROP_EDIT
NO_ROOT_DERIVATION
NO_SHELF_DELEGATION
NO_GLOBAL_ROTATION
```

A WebAuthn PRF output or platform keystore key may wrap the device grant or Recovery Key. WebAuthn PRF produces a credential-associated 32-byte pseudorandom output suitable for local key derivation. The credential must not become a server-visible login identifier.

Persistence levels:

| Level | Persisted material | Consequence |
|---|---|---|
| Ephemeral | None | Browser close loses authority unless exported. |
| Reader | Encrypted Shelf and selected Read capabilities | Compromise exposes readable Drops, not management authority. |
| Editor | Selected per-Drop Edit grants | Compromise permits scoped mutation. |
| Root-enabled | Encrypted Recovery Key wrapper requiring local user verification | Highest convenience and highest endpoint consequence. |

Non-extractable WebCrypto keys reduce direct export but do not protect against hostile code executing in the same origin, which can invoke the key or decrypt through the application. The hardened profile therefore requires a separately authenticated client distribution channel.

---

## 10. Capability links and fragment handling

### 10.1 Authority-separated links

```text
Read Link    → locator + read material
Edit Link    → read material + scoped edit grant
Control Link → management authority and rotation/grant material
```

No UI action should copy a universal link containing every authority by default.

### 10.2 Generic shell route

Prefer:

```text
https://drop.example/#v2/<capability>
```

rather than embedding the locator in a path. The initial request retrieves one generic immutable shell. The fragment is parsed locally.

### 10.3 Handling algorithm

1. Copy fragment bytes into process memory.
2. Validate version, type, checksum, field lengths, and suite.
3. Immediately execute `history.replaceState` with a secret-free route.
4. Decode locator and key material.
5. Submit the locator only inside a padded generic API request.
6. Never send read keys.
7. Persist authority only after explicit user action.
8. Clear clipboard after an optional user-configured interval where platform support permits.
9. Warn that history sync, screenshots, copied messages, recipients, and extensions may already hold the original link.

### 10.4 Split-secret mode

Generate independent random values \(S_1,S_2\). Derive:

\[
K_{drop}=\operatorname{HKDF}(S_1 \parallel S_2,\text{domain and Drop context})
\]

The URL contains \(S_1\); \(S_2\) is communicated through a second channel. This is materially stronger against cloud-synchronized URL history, but not against an endpoint or recipient observing both channels.

---

## 11. Recoverable Shelf and catalog privacy

### 11.1 Why a single Vault is only a convenience profile

A deterministic Vault locator hides catalog plaintext but creates one stable rendezvous object. Repeated accesses identify a persistent pseudonymous client state, and writes can be temporally correlated with Drop operations.

### 11.2 Epoch-sharded catalog

Use fixed recovery epochs and candidate slots. For a 180-day maximum and weekly epochs:

\[
E=\left\lceil \frac{180}{7} \right\rceil = 26
\]

For \(S=256\) slots per epoch:

\[
E\times S=6656\ \text{candidate slots}
\]

Derive:

```text
slot_locator[e,i] = HMAC-SHA-256(
    K_locator,
    "catalog-slot-v2" || u64be(e) || u16be(i)
)

slot_key[e,i] = HKDF-Expand(
    K_catalog,
    "catalog-slot-key-v2" || u64be(e) || u16be(i),
    32
)
```

Each encrypted descriptor contains:

- Drop locator;
- authority type and material;
- locally chosen title and tags;
- immutable maximum expiry;
- current known Head/checkpoint;
- Persona and Grant metadata;
- witness receipts;
- no server-readable Shelf ID.

### 11.3 Leakage statement

A single server observing one recovery scan can group the candidate lookups made in that scan. Sharding removes an explicit stable manifest and improves at-rest separation; it does not provide query privacy by itself.

Stronger alternatives:

- download an entire shared shard;
- single-server computational PIR;
- multi-server information-theoretic PIR;
- ORAM for retrieval and update patterns;
- separate catalog and blob operators plus Tor/OHTTP;
- fixed cover-query schedules.

The product must state which mechanism is active.

---

## 12. Per-Drop identity and Sigils

For each Drop scope nonce \(D\):

```text
persona_seed = HKDF-Expand(
    K_persona_root,
    "drop-persona-v2" || D,
    32
)

PersonaKeyPair = KeyGen(persona_seed)
```

The Persona public key and signature remain inside encrypted revision objects. The server sees only the per-grant API authorization public key needed to enforce mutations.

Sigil:

```text
sigil_seed = SHA-256("drop-sigil-v2" || persona_public_key)
```

Render locally as:

- a mirrored identicon;
- a two-word alias;
- a short fingerprint.

Example:

```text
Silent-Cobalt · 7P4M
```

A user may deliberately create a continuity group whose Persona is reused across selected Drops. The UI must state that any party able to decrypt two such Drops can correlate the Persona across them.

Global public Marks are not part of the default protocol. Grant delivery uses one-time invitation keys or pairwise contact identifiers.

---

## 13. Revision and concurrency model

### 13.1 Immutable revision object

```text
RevisionBody = {
    protocol_version,
    revision_id,
    parent_revision_hashes[],
    key_epoch,
    grant_id,
    persona_public_key,
    persona_alias_version,
    client_time,
    payload_type,
    snapshot_or_patch,
    attachment_manifest
}
```

In audit mode:

```text
persona_signature = Sign(
    persona_private_key,
    "drop-revision-v2" || deterministic_cbor(RevisionBody)
)
```

Encrypt the entire object under a revision-specific key derived from the current content epoch. Bind protocol version, object type, locator, revision ID, key epoch, and algorithm suite in AEAD associated data.

### 13.2 Revision DAG

- initial revision: no parents;
- ordinary edit: one parent;
- merge: two or more parents.

Concurrent edits never silently overwrite one another.

### 13.3 Head object and CAS

```text
HeadState = {
    generation,
    current_heads[],
    visibility_tip,
    grant_state_hash,
    key_epoch,
    expiry,
    witness_checkpoint
}
```

A mutation request includes `expected_generation`. The server accepts only a valid transition from the current generation. A stale client creates a branch or merge after fetching current state.

### 13.4 Visibility

```text
VisibilityEvent = {
    event_id,
    target_revision_hash,
    hidden,
    audience,
    actor_persona,
    client_time,
    parent_visibility_event
}
```

Hide and restore are append-only events. They do not mutate the revision body.

### 13.5 Purge and redaction

- **Hide:** ordinary UI omits the revision.
- **Future-key redaction:** later Grants do not receive keys for a prior epoch.
- **Purge:** server removes selected ciphertext from active storage and leaves a commitment/tombstone where required.

None of these removes copies already acquired by recipients.

### 13.6 Storage efficiency

Use patches with periodic checkpoints. Let \(r\) be revisions, \(m\) current snapshot size, and \(\Delta_i\) patch sizes.

Naive snapshots:

\[
O(rm)
\]

Patch/checkpoint storage:

\[
O\left(m_0+\sum_{i=1}^{r}\Delta_i+\sum_j m_j^{checkpoint}\right)
\]

Create a checkpoint after a bounded patch count or when cumulative patch size exceeds a configured fraction of the current snapshot.

Do not perform cross-Drop plaintext or deterministic ciphertext deduplication; it leaks equality relationships.

---

## 14. Audit mode versus deniable collaboration mode

### 14.1 Audit mode

- Per-Drop Persona signatures authenticate revisions.
- Readers can export plaintext, Persona public key, and signature as transferable pseudonymous evidence.
- The signature does not identify a natural person without external linkage.
- The server cannot inspect the signature because it is encrypted.

### 14.2 Deniable mode

Ordinary public signatures are excluded. A formally specified participant-authentication protocol is required. Depending on collaboration topology, candidates include:

- pairwise deniable authenticated sessions;
- pairwise designated-verifier authentication;
- group protocols whose transcript can be simulated by authorized participants;
- explicit group-ambiguous MAC mode where no individual attribution is claimed.

The UI cannot simultaneously promise externally verifiable per-editor signatures and cryptographic transcript repudiation.

### 14.3 Server request authorization is separate

Even in deniable mode, the server may verify a per-grant public signature over an opaque state transition. This proves only that a scoped authorization private key approved a ciphertext update. It should not be described as proving that a specific Persona authored the decrypted text.

---

## 15. Grant and countersign protocol

### 15.1 Invitation

A delegate creates a one-time invitation:

```text
Invitation = {
    version,
    invitation_id,
    hpke_public_key,
    api_authorization_public_key,
    requested_scope,
    expiry
}
```

### 15.2 Grant offer

```text
GrantOffer = {
    version,
    grant_id,
    target_scope,
    rights_bitmap,
    valid_from,
    valid_until,
    maximum_delegation_depth,
    delegate_api_public_key,
    parent_grant_hash,
    content_key_epoch,
    wrapped_capabilities
}
```

`wrapped_capabilities` is encrypted to the invitation key using RFC 9180 HPKE. The grantor signs the canonical offer in audit mode. Authenticated HPKE modes must be considered carefully because sender-key identifiers can themselves become metadata; sender attribution can instead remain inside the encrypted object.

### 15.3 Countersigned acceptance

```text
GrantAcceptance = {
    grant_offer_hash,
    delegate_scope_persona_public_key,
    accepted_at_device_time,
    delegate_signature
}
```

The final Grant contains offer and acceptance. The server receives only the scoped authorization keys and policy fields it must enforce.

### 15.4 Rights bitmap

| Right | Meaning |
|---|---|
| READ | Decrypt permitted content epochs. |
| APPEND | Add a revision without selecting it as current Head. |
| EDIT | Add and select a new Head. |
| MERGE | Merge concurrent Heads. |
| HIDE | Append visibility events. |
| EXPIRY | Modify expiry within immutable maximum. |
| DELEGATE | Issue subordinate Grants. |
| REVOKE | Revoke subordinate Grants. |
| ROTATE | Rotate content or authorization epochs. |
| PURGE | Request selected ciphertext removal. |
| DELETE | Delete the entire Drop from active service. |
| TRANSFER | Change the management set. |

### 15.5 Shelf-level delegation

Three explicit operations:

1. **Snapshot Grant:** grants access to the current selected set of Drops only.
2. **Steward Grant:** subscribes the delegate to an encrypted Grant feed for present and future Drops under defined rules.
3. **Root clone:** shares the Recovery Key and creates effective co-ownership of the entire cryptographic identity. This is a high-consequence operation, not an ordinary Grant.

### 15.6 Revocation

Revocation can prevent:

- future authorized writes;
- future delegation;
- receipt of future content epochs;
- access through the service after rotation.

It cannot erase prior plaintext, screenshots, exports, or copied old keys.

---

## 16. Server API and authorization

### 16.1 Generic endpoints

```text
POST /v2/object/fetch
POST /v2/object/create
POST /v2/object/cas
POST /v2/object/purge
POST /v2/quota/redeem
```

Request and response bodies are padded. Locators do not appear in ordinary paths or query strings.

### 16.2 Signed mutation request

```text
RequestContext = deterministic_cbor({
    protocol_version,
    operation,
    object_locator,
    expected_generation,
    request_nonce,
    body_hash,
    requested_expiry,
    grant_id,
    key_epoch
})

request_signature = Sign(
    grant_api_private_key,
    "drop-api-request-v2" || RequestContext
)
```

The server stores only per-Drop or per-grant public authorization keys, rights, expiry, and revocation state. Keys are never reused across Drops.

### 16.3 Response uniformity

Missing, expired, deleted, and unauthorized requests should be indistinguishable to an unauthenticated remote client in status, body class, and coarse timing. Authenticated clients may receive encrypted error detail that does not create a public oracle.

### 16.4 Required backend properties

- immutable original creation boundary and maximum expiry;
- transactional state transitions;
- compare-and-swap generation;
- idempotent operation IDs;
- durable writes and startup repair;
- bounded request bodies;
- read-header, read-body, write, and idle timeouts;
- quota-token enforcement before expensive work;
- sharded concurrency control;
- indexed expiry processing;
- no plaintext-aware processing;
- no dynamic labels containing locators in metrics or traces.

---

## 17. Lifetime, purge, and tombstones

Set:

\[
\texttt{MAX\_LIFETIME}=180\times24\times3600=15{,}552{,}000\ \mathrm{s}
\]

At creation:

```text
absolute_max_expiry = creation_time + MAX_LIFETIME
```

For every transition:

```text
now < current_expiry
requested_expiry <= absolute_max_expiry
revision_expiry <= Drop expiry
Grant expiry <= Drop expiry
```

Editing never resets `absolute_max_expiry`.

A tombstone or creation commitment prevents locator reuse until `absolute_max_expiry`, so an old capability cannot revive a logically deleted identifier under a fresh lifetime.

Product states must be reported separately:

```text
Unavailable to service readers: complete / pending
Removed from active primary storage: complete / pending
Removed from replicas: complete / pending / unknown
Removed from backups: date / unknown
Removed from recipient devices: unverifiable
```

---

## 18. Metadata, source privacy, and logging

### 18.1 Separate properties

- content confidentiality;
- at-rest cross-Drop unlinkability;
- live cross-Drop unlinkability;
- source-address privacy;
- access-pattern privacy;
- rollback consistency;
- transcript deniability.

None implies the others.

### 18.2 Network profiles

**Direct HTTPS:** origin and infrastructure observe source and access timing.  
**Tor/onion:** destination service does not receive source IP; local/guard/global-correlation assumptions remain.  
**OHTTP:** relay sees client transport identity but not encapsulated request; gateway/target sees request but not client transport identity, provided relay and gateway do not collude.  
**PIR/ORAM:** hides selection/access patterns according to the chosen construction; adds CPU, bandwidth, state, and implementation complexity.

### 18.3 Split operators

Hardened deployment separates:

- blob store;
- catalog store;
- quota issuer;
- OHTTP relay;
- witness.

The privacy claim depends on stated non-collusion assumptions. Merely deploying separate processes under one operator does not create meaningful organizational independence.

### 18.4 No-log scope

Audit separately:

- application;
- reverse proxy;
- load balancer;
- CDN/WAF;
- object store;
- host journal;
- DNS and TLS termination;
- APM/tracing;
- crash reporting and core dumps;
- provider flow logs;
- backups and snapshots;
- support systems;
- payment and quota issuance.

“No logs” means intended retained telemetry under operator control. It does not mean the running service cannot observe a request or that a provider/global observer has no metadata.

---

## 19. Client integrity and content rendering

### 19.1 Ordinary browser client

Required controls:

- dedicated cryptographic origin;
- separate sandbox origin for rendered active content;
- no third-party JavaScript, fonts, analytics, avatars, or previews;
- strict CSP and Trusted Types;
- no inline scripts or styles;
- no `eval` or dynamic code loading;
- reproducible build artifacts;
- immutable versioned resources;
- referrer suppression;
- no plaintext in path, query, page title, or social-preview metadata.

These controls reduce injection and accidental supply-chain risk. They do not defeat a malicious top-level origin.

### 19.2 Hardened client

- signed reproducible native binary or installed signed bundle;
- threshold-signed release manifest;
- independent source and binary mirrors;
- rollback-protected update metadata;
- no mandatory update before opening an existing capability;
- explicit network allowlist;
- Tor/onion support;
- deterministic protocol test vectors.

Isolated Web Apps are useful where Chromium support is acceptable because they are installed and delivered through Signed Web Bundles rather than loaded live over ordinary HTTP. They are not a cross-browser replacement for a native client.

### 19.3 Content handling

| Type | Treatment |
|---|---|
| Plain text/code | Text nodes only; local syntax highlighting. |
| Markdown | Strict sanitizer; remote media blocked by default. |
| HTML/SVG | Download or isolated scriptless sandbox origin. |
| PDF | Download or isolated viewer with no key-origin access. |
| Archives | Local extraction with path, size, and recursion limits. |
| Executables | Download only; generic content type. |

---

## 20. Padding and traffic shape

Provide two implementation profiles:

### 20.1 Simple classes

```text
4 KiB
16 KiB
64 KiB
256 KiB
1 MiB
4 MiB
```

Power-of-two padding is simple and bounds ciphertext below approximately twice the unpadded size, excluding the minimum bucket and framing.

### 20.2 Balanced Padmé profile

Padmé reduces length leakage with lower maximum overhead than power-of-two padding; the published PURB construction reports at most 12% overhead. Adoption requires exact test vectors, implementation review, and padding of network frames as well as stored objects.

### 20.3 Rules

- compress before encryption only;
- never share compression context across Drops or between attacker-controlled and secret values;
- pad after serialization/compression and before AEAD;
- pad upload and download frames, not only stored blobs;
- keep the previous bucket floor for visibility/purge metadata transitions where required;
- do not claim exact-length privacy beyond the configured class.

---

## 21. Anonymous quota and abuse controls

The service cannot inspect ciphertext content. Controls must be structural:

- no public index or search;
- no server-rendered preview;
- maximum object and attachment size;
- maximum revisions and Grants;
- absolute 180-day lifetime;
- one-use write tokens;
- optional proof of work;
- bandwidth budgets;
- report-by-opaque-locator disablement;
- safe response headers;
- no burn-on-GET.

Privacy Pass provides unlinkable issuance/redemption properties under its stated deployment assumptions. The issuer, attester, origin, and redemption timing must be assessed together; collapsing them into one correlating operator defeats much of the value.

Paid capacity should use prepaid blind vouchers rather than a recurring account token. The payment provider may still know who purchased capacity; the storage service should not learn which Drop consumed it.

---

## 22. Revised requirements added by this review

| ID | Requirement |
|---|---|
| R-URL-01 | Parse and immediately scrub every capability fragment from the visible URL. |
| R-URL-02 | Provide optional split-secret links. |
| R-URL-03 | Never consume a one-read object on GET or preview fetch. |
| R-ID-01 | No global identity public key is server-visible by default. |
| R-ID-02 | Personas and API keys are independently scoped per Drop or Grant. |
| R-ID-03 | Stable cross-Drop Persona continuity is explicit opt-in. |
| R-REV-01 | Revisions are immutable independently encrypted objects. |
| R-REV-02 | Concurrent edits form a DAG; no silent last-writer-wins. |
| R-REV-03 | Visibility changes are append-only events. |
| R-REV-04 | Server generation checks are not represented as sufficient rollback protection. |
| R-GRANT-01 | Grants use standardized HPKE and canonical versioned structures. |
| R-GRANT-02 | A Grant includes exact rights, scope, expiry, parent, depth, epoch, and revocation identity. |
| R-GRANT-03 | “Countersign” requires delegate acceptance authentication. |
| R-AUTH-01 | Mutation uses scoped request signatures, not replayable bearer caps sent on every write. |
| R-LIFE-01 | Maximum expiry is immutable from creation. |
| R-LIFE-02 | Expired records cannot be mutated or resurrected. |
| R-LIFE-03 | Locator reuse is blocked through the original maximum lifetime. |
| R-CAT-01 | Recoverable Shelf is a distinct privacy profile with explicit access-pattern leakage. |
| R-CAT-02 | Local-only Shelf remains available as a no-server-catalog mode. |
| R-CLIENT-01 | Ordinary web mode explicitly trusts the application origin. |
| R-CLIENT-02 | Hardened mode uses an independently authenticated signed client. |
| R-CLIENT-03 | Service-worker persistence is not represented as an origin-independent root of trust. |
| R-NET-01 | Source anonymity claims require Tor/onion or a documented oblivious-relay deployment. |
| R-NET-02 | OHTTP non-collusion assumptions are part of the product state. |
| R-QUOTA-01 | Public creation requires anonymous bounded authorization or proof of work. |
| R-ERROR-01 | Public existence and authorization responses are uniform. |
| R-STORAGE-01 | State updates are durable, atomic, repairable, and crash-tested. |
| R-STORAGE-02 | Exact underlying filesystem/object-store timestamps are included in metadata analysis. |
| R-CRYPTO-01 | All signed objects use deterministic canonical serialization. |
| R-CRYPTO-02 | Algorithm identifiers and version are authenticated. |
| R-CRYPTO-03 | PQ/hybrid algorithms are suite-extensible but not mandatory until an interoperable reviewed profile is selected. |
| R-MODE-01 | Audit signatures and deniable collaboration are separate, mutually explicit modes. |

---

## 23. Assumption Register and falsification probes

| ID | Assumption | Dependent result | Falsification probe |
|---|---|---|---|
| A-01 | Endpoint and OS are not already controlled. | All key/plaintext confidentiality. | Instrument browser, clipboard, screen, process memory, and local storage with a hostile extension or debugger. |
| A-02 | Client binary/bundle is authentic for the selected profile. | Protection from active origin. | Serve a targeted bundle exporting fragments; hardened client must reject it. |
| A-03 | Recovery Key has 256 CSPRNG bits. | Resistance to offline catalog/key guessing. | Replace RNG with predictable/repeated output and verify detection or catastrophic test failure. |
| A-04 | Every Drop and Grant uses independent scoped secrets. | Cross-Drop unlinkability. | Compare full server-visible records for repeated public keys, locators, token serials, and nonce/key reuse. |
| A-05 | User retains Recovery Key or selected export. | Clean-device recovery. | Recover from a new device containing no local state. |
| A-06 | Recipients can retain plaintext. | Revocation/deletion are future-only. | Export and screenshot before revocation; verify protocol makes no contrary claim. |
| A-07 | Audit and deniable modes are not conflated. | Attribution semantics. | Give transcript to an external verifier and determine whether it can be independently validated. |
| A-08 | Device time is untrusted unless witnessed. | Edit-time interpretation. | Change system clock and timezone before editing. |
| A-09 | Server may deny, withhold, replay, or fork state. | Availability and consistency limits. | Return older valid Head, split two clients, and withhold witness updates. |
| A-10 | Hardened operators do not all collude. | Network/catalog separation. | Merge relay, gateway, catalog, blob, issuer, and witness logs and test correlation. |
| A-11 | Tor/OHTTP is used when source privacy is claimed. | Origin source-address privacy. | Capture origin-side transport metadata under direct and protected profiles. |
| A-12 | Catalog capacity is bounded. | Deterministic complete recovery. | Fill every slot, induce collisions, and recover after concurrent writes. |
| A-13 | Padding classes cover permitted objects. | Bounded size leakage. | Test values immediately around every class boundary and observe network/store sizes. |
| A-14 | Immutable max expiry is enforced by every mutation path. | 180-day maximum. | Update at day 179, replay old requests, restore backups, and attempt resurrection. |
| A-15 | Storage and backup deletion follow stated policy. | Purge claims. | Restore every replica/backup after purge. |
| A-16 | No third-party resource is loaded in key origin. | No passive third-party fragment/plaintext leak. | Capture all egress from every route and renderer. |
| A-17 | Single-server recovery does not claim query privacy. | Accuracy of privacy statement. | Group a complete recovery scan from server traces. |
| A-18 | No-log claim is bounded to operator-controlled intended retention. | Retrospective metadata minimization. | Audit every infrastructure and support layer separately. |
| A-19 | Coercion-resistant hidden Shelves are out of baseline scope. | Meaning of plausible deniability. | Acquire local device state and inspect whether multiple roots leave residue. |
| A-20 | Captured ciphertext can outlive server expiry. | PQ migration horizon. | Model long-term retention of Grant envelopes and future asymmetric compromise. |
| A-21 | Anonymous quota roles do not trivially correlate. | Token unlinkability. | Correlate issuance and redemption by IP, timing, batch, token class, and payment event. |
| A-22 | Browser history scrubbing occurs before further navigation. | Reduced local persistence. | Open link, inspect history/sync/restore state, and verify known residual copies. |
| A-23 | Corrupt encrypted Shelf state fails closed. | No accidental catalog overwrite. | Corrupt one byte, unlock, and attempt any write. |
| A-24 | CAS and revision DAG are implemented consistently. | No silent lost updates. | Race two editors from the same Head and verify both revisions remain reachable. |

---

## 24. Remaining product decisions

These decisions cannot be silently inferred from cryptographic primitives:

1. **Fixed 180 days versus calendar six months.** This report specifies fixed 180 days for deterministic enforcement. A calendar-month interpretation requires a canonical UTC calendar algorithm and test vectors.
2. **Default Shelf profile.** Recoverable Shelf satisfies the stated recovery requirement; Local-only provides stronger catalog privacy.
3. **Default attribution mode.** Audit mode is implementable with standard signatures; deniable mode requires a separate protocol program.
4. **Native client commitment.** Strong active-origin resistance requires it or an equivalent independently authenticated installed bundle.
5. **Catalog privacy budget.** Epoch slots, download-all shard, PIR, or ORAM.
6. **Operator separation.** Whether catalog, blob, relay, token issuer, and witness are truly independent entities.
7. **Anonymous public admission.** Privacy Pass issuer, proof of work, prepaid capacity, invite-only, or a combination.
8. **Attachment scope.** Text-only v1 materially reduces parser and abuse surface.
9. **Shelf stewardship.** Snapshot Grants versus future-Drop feed semantics.
10. **Witness evidence tradeoff.** Consistency evidence creates durable commitments and timestamps that may be undesirable in deniable mode.

---

## 25. Self-red-team and quality-gate result

### QG1 — Requirement coverage

Pass. Every original functional property is represented, and contradictions are converted into explicit profiles or modes.

### QG2 — Assumptions

Pass. Assumptions and falsification probes are in §23.

### QG3 — Cryptographic consistency

Pass at architecture level. Read/Edit/Control authority is separated; root, Persona, content, server authorization, and quota keys are domain-separated; public audit signatures are not described as deniable.

### QG4 — Lifetime and units

Pass after correction. The protocol cap is fixed at 15,552,000 s. Umbra’s sliding cap and resurrection behavior are rejected.

### QG5 — Concurrency and history

Pass at architecture level. Immutable revisions, DAG parents, Head CAS, visibility events, checkpoints, and witnesses cover lost-update, rewrite, rollback, and fork classes without claiming that one control solves all of them.

### QG6 — Metadata claims

Pass after qualification. At-rest unlinkability, live access correlation, source address, request selection, and operator logging are separate properties.

### QG7 — Implementation suitability

Umbra fails. Its browser client cannot parse, and its current protocol violates critical invariants. The Go storage component may be reused only as disposable scaffolding after a complete protocol redesign; using the existing workspace as a security baseline would preserve incorrect semantics.

### QG8 — Bounded scope expansion

Pass. New high-impact areas identified include fragment synchronization, service-worker replacement, filesystem times, quota/payment correlation, corrupt-catalog overwrite, orphan operations, CSP/rendering mismatch, and JavaScript-disabled hardened-browser operation.

---

## 26. Final integration statement

The colleague reports do not displace the prior architecture. They refine it.

The consolidated system is therefore:

1. a capability-addressed encrypted **Drop** service;
2. with optional ephemeral, local-only, recoverable, and hardened profiles;
3. a random client-owned 256-bit **Recovery Key**;
4. independent per-Drop content, Persona, and authorization material;
5. separate Read, Edit, and Control capabilities;
6. immediate fragment scrubbing and optional split-secret links;
7. a client-side **Shelf** with sharded or oblivious recovery;
8. immutable encrypted revision objects in a DAG;
9. an encrypted generation-controlled Head;
10. append-only visibility events rather than destructive history mutation;
11. purpose-built HPKE-delivered, scoped, countersigned Grants;
12. per-grant server request signatures rather than raw mutation bearer secrets;
13. an immutable 180-day maximum lifetime;
14. tombstones preventing expiry/deletion resurrection;
15. Tor/onion or OHTTP for documented source-privacy profiles;
16. anonymous quota tokens or bounded proof of work;
17. optional independent consistency witnesses;
18. explicit audit and deniable collaboration modes;
19. a signed client for the active-origin threat model;
20. no claim of absolute anonymity, guaranteed recipient-side deletion, universal non-attribution, or warrant immunity.

---

## 27. Provenance

### Reviewed workspace evidence

- `report.md`, especially lines 84–177, 181–223, 227–279, 283–365.
- Umbra `README.md`, `DESIGN.md`, `PROVENANCE.md`, `docs/00-DECOMPOSITION.md` through `docs/11-OPEN_QUESTIONS.md`.
- Umbra source files under `cmd/`, `internal/`, and `web/src/`.
- Executed: `go test ./...`, `go vet ./...`, direct ES-module imports, and a temporary expiry/resurrection test removed after execution.

### Primary specifications and papers

- RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function.
- RFC 8032 — Edwards-Curve Digital Signature Algorithm.
- RFC 8949 — Concise Binary Object Representation; deterministic encoding requirements.
- RFC 9180 — Hybrid Public Key Encryption.
- RFC 9458 — Oblivious HTTP.
- RFC 9576 and RFC 9577 — Privacy Pass architecture and HTTP authentication scheme.
- RFC 9162 — append-only Merkle consistency-proof model.
- W3C Web Cryptography Level 2 — script injection as equivalent to remote code execution and key/data exfiltration risk.
- W3C Web Authentication Level 3 — PRF extension and 32-byte output.
- W3C Service Workers — service-worker update/script fetches use service-workers mode `none`; active worker is not an independent self-pinning root.
- Tor Project, Tor Browser security levels — Safest disables JavaScript by default.
- Nostr NIP-01 — Schnorr signatures over `secp256k1`.
- BIP-39 — deterministic-wallet mnemonic and UTF-8 NFKD requirements.
- BIP-173 — Bech32 maximum total length of 90 characters.
- Borisov, Goldberg, Brewer, “Off-the-Record Communication, or, Why Not to Use PGP,” DOI 10.1145/1029179.1029200.
- Signal X3DH specification — ordinary signatures reduce deniability.
- Nikitin et al., “Reducing Metadata Leakage from Encrypted Files and Communication with PURBs,” PoPETs 2019, DOI 10.2478/popets-2019-0056.
- NIST FIPS 203 — ML-KEM.
- NIST FIPS 204 — ML-DSA and public-signature non-repudiation semantics.
- `draft-ietf-hpke-pq-05`, 2026-07-06 — post-quantum and hybrid algorithms for HPKE; Internet-Draft, not final RFC.

No external source code was incorporated into this review.
