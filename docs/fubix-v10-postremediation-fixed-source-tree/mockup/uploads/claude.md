## 0. Terminology (decide first — it leaks into every identifier, route and UI string)

| Concept | Recommendation | Rationale / rejected alternatives |
|---|---|---|
| The entry | **drop** | Short, verb+noun, no "paste" legacy baggage. Rejected: *paste* (Pastebin association), *gist* (GitHub TM risk), *shard* (implies partial). |
| An immutable version of a drop | **revision** | Keep boring. Internal ID: `rev`. |
| The user's root secret | **seed** | Wallet-idiom, users already understand "write it down, we can't recover it." |
| The public form of an identity | **handle** (string) + **sigil** (rendered identicon) | *Fingerprint* is accurate but scares non-experts; keep it as the expert-mode label. |
| The encrypted list of a user's drops | **satchel** or **index** | Avoid "vault"/"account" — both imply server-side state that must not exist. |
| Delegation | **countersign** (verb), **cosigner** (noun) | Already your word, and it maps 1:1 to capability certificates. |
| A drop's URL secret | **unlock key** | Distinguish from `seed`. |

Naming constraint: **the word "account" must never appear in the product.** It creates the expectation of recovery, support, and a server-side record — all three of which you are explicitly not building.

---

## 1. Structural decomposition of the braindump

Your dump collapses into six orthogonal subsystems. They have very different difficulty profiles, and three of them contain irreconcilable requirement conflicts.

| # | Subsystem | Your bullets | Difficulty | Contains a hard conflict? |
|---|---|---|---|---|
| S1 | Content confidentiality | fragment key, client-side decrypt | Low — solved art | No |
| S2 | Identity & keying | no login, single cryptographic identity, derived persisted key | Medium | No |
| S3 | Discovery / index ("see all my drops") | enumerate + manage, recover from identity string | **Very high** | **Yes — see C1** |
| S4 | Mutable history | edit log, timestamps, hideable revisions | High | **Yes — see C2** |
| S5 | Authorization & delegation | countersign at account/entry level, sigils | High | **Yes — see C3, C5** |
| S6 | Metadata & operator resistance | no IP/access logs, warrant immunity, deniability | **Very high** | **Yes — see C4, C6** |

---

## 2. Requirements register

### Functional

| ID | Requirement | Source |
|---|---|---|
| FR-01 | Create a drop; content encrypted client-side before any network egress. | stated |
| FR-02 | Unlock key transported in URI fragment; never in path, query, header, or body. | stated |
| FR-03 | Read a drop given `{drop_id, unlock_key}` with zero server-side authorization. | stated |
| FR-04 | Enumerate all drops reachable from a seed, after total client-state loss. | stated |
| FR-05 | Edit a drop, producing an ordered, tamper-evident revision chain. | stated |
| FR-06 | Display revision authorship as a deterministic sigil derived from the writer's key. | stated |
| FR-07 | Display revision times. | stated |
| FR-08 | Hide (soft) and redact (hard) a revision while preserving chain verifiability. | stated + derived |
| FR-09 | Delete a drop; delete an entire satchel. | stated |
| FR-10 | Set TTL per drop, `0 < ttl ≤ 180d`, editable downward and upward within cap. | stated |
| FR-11 | Countersign at drop scope: grant another handle read/write/delete/delegate. | stated |
| FR-12 | Countersign at satchel scope: grant another handle control over all present drops. | stated |
| FR-13 | Revoke a countersign. | **implied but not stated — see C7, it is not fully achievable** |
| FR-14 | Rekey/rotate a seed and migrate drops. | derived from FR-13 |
| FR-15 | Export/import satchel as an offline file. | derived from FR-04 (this is the escape hatch when S3 is set to unlinkable mode) |

### Non-functional

| ID | Requirement |
|---|---|
| NFR-01 | Read path ≤ 1 RTT + decrypt; TTI < 1.5 s on mid-tier mobile over 3G. |
| NFR-02 | Zero third-party JavaScript, zero third-party fonts loaded by script, zero analytics, zero error reporting that captures `location.href`. Non-negotiable given FR-02. |
| NFR-03 | Marginal cost per drop bounded; storage and **egress** must survive the padding and bucketing multipliers introduced in §5. |
| NFR-04 | Functional with JS-only, no server-side rendering of plaintext, ever. |
| NFR-05 | Fully operable over Tor Browser at `Safest` security level — which disables WASM. **This kills libsodium-wasm as a sole dependency; you need a WebCrypto/asm.js fallback path.** |
| NFR-06 | Offline-capable PWA; the service worker is also your code-pinning mechanism (§6.1). |

### Security

| ID | Requirement |
|---|---|
| SR-01 | Server observes only: opaque locator, opaque padded ciphertext, write-authorization signature, coarse timestamp. |
| SR-02 | Ciphertext length must not leak plaintext length beyond a coarse class. |
| SR-03 | No cross-drop cryptographic linkage observable by the server (no reused public keys, no reused nonces, no shared signature keys). |
| SR-04 | Client IP must not be observable by the entity that holds the ciphertext. |
| SR-05 | Compromise of the persisted client key must not yield the seed. |
| SR-06 | Long-lived key-encapsulation must be PQ-hybrid (harvest-now-decrypt-later applies to satchels and countersign stanzas, not to 180-day content). |
| SR-07 | User-supplied content must execute in an origin that cannot reach satchel storage. |
| SR-08 | Write authorization must be enforceable server-side without the server learning who the writer is. |

---

## 3. The conflict register — this is the part you actually need

These are not risks to be mitigated. They are **logical contradictions in the stated goal set.** Each requires an explicit product decision from you before any code exists.

### C1 — Server-recoverable index ⊥ server-side unlinkability *(fatal, blocks S3)*

> "the user shall be able to see all pastes / drops" + "the server must not be aware of connections between entries and a shared user identity"

To enumerate your drops after a wipe, you must send the server something derived from your seed. Any deterministic derivation is a linkage tag by construction. Encryption of the *contents* is irrelevant; the **access pattern** is the leak.

Four resolutions, pick one explicitly:

| Option | Mechanism | Server learns | Cost |
|---|---|---|---|
| **A. Deterministic locators** | `L_i = HMAC(HKDF(seed,"idx"), i)`, walk `i` until miss | Co-access set, trivially, from request grouping/timing | Free |
| **B. Encrypted manifest** | one blob at `L_m = HMAC(k_idx,"manifest")` holding `[{drop_id, key}]` | That a manifest exists and is fetched; correlates manifest writes to drop writes temporally | Free; single point of catastrophic loss |
| **C. Bucketed locators** | locator truncated to *b* bits; server returns the whole bucket; client filters | Membership in a bucket of size `N/2^b` | **Egress × bucket size.** 1M drops, b=16 → ~15 blobs per lookup |
| **D. No server index** | satchel lives only in IndexedDB + user-exported file (FR-15) | Nothing | Wipe = permanent loss unless the user exported |

**Recommendation:** ship **D as the default** with an aggressive export/backup UX, and offer **C as an opt-in** ("Recoverable satchel — costs privacy, here is exactly how much"). B is what everyone ships and it is a lie by omission. A is B with worse ergonomics.

Note also: even under C or D, an adversary who **compromises the client device** gets the full linkage anyway. Unlinkability here defends against the *server*, not against forensics.

### C2 — Signed edit log ⊥ plausible deniability *(fatal to a stated goal)*

Ed25519 signatures are **non-repudiable by design**. A signed revision chain is a cryptographic proof, valid forever and to third parties, that the holder of key *K* authored that text. That is the exact opposite of plausible deniability, and it survives seizure of the seed.

Fix — split the two needs, which you have conflated:

- **Attribution among participants** (who edited what, for the sigils): use a **MAC keyed by the drop's shared read key** — `tag = BLAKE3_keyed(k_drop_auth_<handle>, canonical(rev))`. Anyone who can read the drop can also forge the tag, so it is authentic *to participants* and worthless as evidence *to a court*. This is the OTR/Signal deniability construction and it is the correct default.
- **Write authorization** (server must reject unauthorized writes): here you *need* a real signature, but it can be over a **content-independent** statement — `Sign(sk_drop, drop_id ‖ H(blob) ‖ seq)`. The server verifies capability; the signature commits to a hash, and since the blob is padded and encrypted, the signature proves "someone with write rights posted opaque bytes," not "this person wrote this sentence."

### C3 — Stable recognizable sigil ⊥ per-drop key unlinkability

If a cosigner's sigil is stable across drops, the sigil *is* the cross-drop linkage tag (SR-03 dies). If keys are per-drop, the same human shows a different sigil in every drop and the feature loses its purpose.

Resolution: sigils are **per-drop by default**; a user may opt a specific handle into a **stable pseudonym** on a per-drop basis, with a one-line consequence statement in the UI ("Anyone who sees both drops can tell it was you"). Never default to stable.

### C4 — "No IP logs" is a policy, not an architecture

Your TLS terminator sees every client IP. So does your CDN, your host, and every transit AS. "We don't keep logs" is a promise that has been defeated in court repeatedly via upstream provider records and live tap orders. To make SR-04 *architectural*:

- **Tor onion service (v3)** as a first-class front door. No exit node, no IP at any layer, near-zero cost. This is the single highest-leverage control in the whole design.
- **OHTTP (RFC 9458)** for the clearnet path: a relay (sees IP, not payload) and a gateway (sees payload, not IP), operated by **legally distinct entities in distinct jurisdictions**. This is the Apple Private Relay / Cloudflare-Fastly model and it is the state of the art you asked about.
- If you ever add paid tiers, **payment is the deanonymizer.** Anonymous tokens only (§7).

### C5 — Server-enforced authorization ⊥ "server cannot know what data belongs where"

Something must stop an arbitrary requester from overwriting or deleting any drop. That is authorization, and authorization requires the server to evaluate a predicate about the writer. The reconciliation is that the predicate must be **per-drop and key-blinded**:

```
drop record (server-visible):
  drop_id      : random 128-bit, no derivation from seed
  writers      : set of Ed25519 pubkeys, each derived per-drop
  head_seq     : monotonic counter
  head_hash    : BLAKE3 chain tip
```

The server checks `Verify(pk ∈ writers, sig over drop_id‖H(blob)‖seq)` and `seq == head_seq+1`. It learns "these pubkeys may write this drop" and nothing else, because every pubkey is `Ed25519(HKDF(seed, "sign" ‖ drop_id))` — a fresh, unlinkable key per drop. The `seq` check is also your rollback defence.

### C6 — Warrant immunity ⊥ the operator serves the JavaScript *(the unfixable one)*

**State this in your threat model in plain language or the entire project is dishonest.** Any web-delivered E2EE app can be defeated by the operator, or by anyone who compels the operator, serving a modified bundle to a targeted user that posts `location.hash` to a collector. The fragment-key model, PrivateBin, Proton, Cryptee, Tutanota — all share this hole. It defeats "immune against warrants for authorship of an entry" for *targeted* users, though not for bulk retrospective compulsion.

Partial mitigations, in descending order of actual effect:

1. **Signed Web Bundles / Isolated Web Apps** — genuinely fixes it; support is narrow, verify current browser status.
2. **A browser extension or native client**, published to a store with reproducible builds — moves trust to a distribution channel you do not control.
3. **Service-worker code pinning (TOFU)**: the SW refuses to accept a bundle whose hash is not in an append-only log the user's client has gossiped about. Practical for a PWA, and cheap.
4. **Binary transparency**: publish every bundle hash to a public Merkle log (Sigstore/Rekor, or a CT-style log). Turns silent targeting into detectable targeting. Combine with 3.
5. SRI + immutable versioned assets + reproducible builds + third-party mirrors. Table stakes; defeats accidents, not compulsion.

### C7 — Countersign revocation is not retroactive

You cannot un-give a key. Revoking a cosigner at drop scope means: server drops their pubkey from `writers` (stops *future* writes — enforceable) **and** the drop must be rekeyed and re-encrypted, and the URL/unlock key rotated and redistributed (stops *future reads* — requires user action). Satchel-scope revocation means rekeying every drop in the satchel. Budget for this as a real, slow, user-visible operation, not a toggle. Any content the cosigner already read is gone forever.

### C8 — "Delete" ⊥ already-distributed unlock keys

Crypto-shredding is the only real delete, and it requires that you control the key. For a shared drop, you do not — it is in someone's URL bar, browser history, Slack unfurl cache, and their vendor's cloud sync. Server-side deletion is a **request**, subject to backups, replicas, CDN caches, and legal-hold preservation orders. Label the button "Delete from server," not "Delete."

Corollary: **the 6-month expiry is housekeeping, not a security control.** A client refusing to render past `exp` is advisory — anyone can patch the client, and the ciphertext is already retrievable. Enforce it server-side for cost reasons and be honest that it is not a guarantee.

### C9 — Anonymous writes ⊥ abuse control ⊥ affordability

You have specified an unauthenticated, unlogged, content-blind write endpoint. That is a free storage/DDoS target, a malware and C2 dead-drop, and an unmoderatable hosting surface. This is a **viability** issue, not a side note: as an EU-established operator you inherit DSA Art. 16 notice-and-action duties and hosting-provider obligations you *structurally cannot* satisfy by inspection, only by opaque-ID takedown. Design for it explicitly:

- Report-by-URL → delete-by-opaque-ID, published transparency report, no ability to enumerate.
- Hard caps: blob size, revisions per drop, TTL, per-token write budget.
- Rate limiting without identity — §7.

### C10 — "Derive a key from the identity string and persist that to prevent exfiltration"

Your instinct is right, the mechanism is underspecified. Persisting a derived key rather than the seed limits blast radius only if the derived key is **strictly less capable**. Concretely:

- Persist `k_read` (decrypts satchel + drops) as a **non-extractable `CryptoKey`** in IndexedDB (`extractable: false`). XSS can *use* it, cannot *read* it — meaningfully raises attack cost and prevents offline reuse of stolen material.
- Do **not** persist `sk_sign` / `sk_delegate`. Require seed re-entry (or a WebAuthn PRF unlock) for mutation, delegation, and revocation. This is where the security actually accrues.
- **WebAuthn PRF extension** is the state-of-the-art answer to your "prevent exfiltration" question: the seed is wrapped by a hardware-held secret, unwrapped only after a user gesture, and lives in memory only. Note the linkability caveat: a resident credential is a stable identifier if the server ever sees it — so use it purely as a local key-wrapper, never as a server-visible authenticator.
- Understand the ceiling: none of this survives C6. A hostile bundle can use `k_read` and exfiltrate the plaintext.

---

## 4. Identity: what state-of-the-art systems actually do

You asked what real tools use to authenticate without a login. Ranked by fit:

| System | Primitive | Fit here |
|---|---|---|
| **Nostr (NIP-19)** | Ed25519/secp256k1 privkey, bech32 `nsec…`/`npub…` | Near-exact match: identity *is* a keypair, no server record, deployed at scale |
| **age** | X25519 recipient strings, stanza-based multi-recipient wrapping | Adopt the **file format** wholesale for countersign key-wrapping; it is audited |
| **BIP-39 + SLIP-0010** | 24-word checksummed mnemonic, HD derivation incl. Ed25519 | Adopt for seed encoding and subkey derivation |
| **UCAN / Macaroons** | self-signed, offline-verifiable, attenuable capability chains | **Adopt for countersign.** This is precisely your delegation model |
| **Privacy Pass (RFC 9576/9577/9578)** | VOPRF-based unlinkable tokens | Adopt for anonymous rate limiting |
| **WebAuthn PRF** | hardware-derived symmetric secret | Adopt as optional seed-wrapper only |
| **OPAQUE (aPAKE)** | server never learns the password | Rejected — requires a server-side account record, kills C1 |
| **Signal SVR** | PIN + HSM-attested recovery | Rejected — requires trusted enclaves and a server-side identity |

**Encoding:** bech32m (BIP-350) with a distinctive HRP. Checksummed, case-insensitive, QR-friendly, error-locating. Optionally render as 24 BIP-39 words for handwriting. Never present raw hex — transcription errors will be your #1 support burden and you have no support channel.

---

## 5. Concrete cryptographic construction

```
seed              := 256-bit CSPRNG                      # the entire identity
k_idx             := HKDF(seed, "satchel-index.v1")
sk_sign(d)        := Ed25519(SLIP-0010 / HKDF(seed, "drop-sign.v1" ‖ d))
sk_kem(d)         := X25519  ‖ ML-KEM-768   (hybrid, HKDF(seed,"drop-kem.v1"‖d))
k_content(d,r)    := random 256-bit per revision, wrapped to recipients age-style
k_auth(d, handle) := HKDF(k_content_root(d), "attest.v1" ‖ handle)   # deniable MAC key
```

| Layer | Choice | Note |
|---|---|---|
| Content AEAD | **AES-256-GCM-SIV** or XChaCha20-Poly1305 | **Use a nonce-misuse-resistant mode.** You will reuse a nonce on an edit path eventually; SIV makes that survivable. |
| Recipient wrapping | X25519 **+ ML-KEM-768 hybrid**, age stanza framing | SR-06: satchels and countersign stanzas are long-lived. 180-day content is not the concern; *identity* material is. |
| Signature (authorization) | Ed25519 per-drop | Verify current `Ed25519` WebCrypto coverage across your target browsers; keep a JS fallback for NFR-05 |
| Attribution (deniable) | BLAKE3-keyed MAC | Per C2 |
| Chain | `H_n = BLAKE3(H_{n-1} ‖ canonical(R_n))` | Canonicalization bugs are a classic forgery vector — use a strict, length-prefixed, non-JSON encoding |
| Padding | **Padmé** (PURB, Nikitin et al., PETS'19) | ≤12% overhead, log-log length classes. Mandatory for SR-02 |
| Passphrase stretch (optional 2nd factor) | Argon2id, m≥256 MiB, t=3, p=1 | Benchmark on low-end Android; this is a UX cliff |

**Compression:** compress-then-encrypt is acceptable *only* because the ciphertext is Padmé-padded. Without padding, compressed length is a content oracle (CRIME/BREACH class). Never share a compression context between attacker-influenced and secret data.

**Zeroization:** JavaScript gives you none. GC copies of key material persist in the heap and in swap. Minimize key lifetime in memory; assume forensic recovery from a live device.

---

## 6. Edit log — the design you asked for

### 6.1 Structure

Each revision is an independently addressed blob:

```
server-visible header (unencrypted, small):
  drop_id, seq, prev_hash, server_ts_coarse, sig(sk_sign(drop))
encrypted body:
  { client_ts, author_handle, attest_mac, content_ciphertext }
```

Client verifies the full chain on load. `seq` monotonicity is enforced server-side, which gives you concurrent-write rejection for free.

### 6.2 What the chain does and does not protect against

| Attack | Detected? | Control |
|---|---|---|
| Server mutates a revision | ✅ | hash chain + AEAD |
| Server reorders revisions | ✅ | `prev_hash` + `seq` |
| Server deletes a middle revision | ✅ | chain break |
| **Server withholds the tip (rollback)** | ❌ | needs gossip or an external anchor |
| **Server equivocates — shows different histories to different viewers (fork attack)** | ❌ | **this is the hard one** |

Fork/rollback are the classic untrusted-append-only-log problems and they are *not* solved by hashing. Options, in cost order: (a) accept as documented residual risk; (b) put `seq` in the shared URL fragment so any reader detects a rollback below what the sharer saw — cheap, catches the naive case; (c) anchor tip hashes to a public transparency log or OpenTimestamps — real, costs money and latency.

### 6.3 Timestamps

Two incompatible sources, ship both and label them:

- **Client time, inside the ciphertext.** Trustworthy to participants, **forgeable by the author**. That is a *feature* for deniability and a bug for audit. This is your display default.
- **Server time, coarse.** Not forgeable by the author, forgeable by the server, and it leaks an activity fingerprint — commit-time clustering deanonymizes timezone and sleep schedule with alarming reliability. **Round to ≥1 h and add client-side randomized upload jitter.**

### 6.4 Hiding vs redacting

| Mode | Mechanism | Honest description |
|---|---|---|
| **Hide** | UI flag inside ciphertext | Cosmetic. Ciphertext remains; anyone with the key and a patched client sees it. |
| **Redact** | Server deletes the body; a tombstone retains `H_n` and `seq` | Chain stays verifiable, content unrecoverable *from the server*. |

Ship **redact** as the real feature and hide as convenience, with the difference stated in the UI in one sentence. Neither retracts what a reader already saw, and the count of redacted revisions is itself metadata.

---

## 7. Anti-abuse without identity

Required by C9, omitted from your dump entirely.

1. **Privacy Pass tokens** (RFC 9576/9577/9578, VOPRF): user solves one CAPTCHA/PoW, receives *N* blinded tokens, spends one per write. Issuance and redemption are cryptographically unlinkable. This is the correct primitive.
2. **Memory-hard client puzzles** scaled to blob size, as an anonymous fallback with no issuance step.
3. **RSA blind signatures (RFC 9474)** if you ever want paid-but-anonymous write capacity — the only way to reconcile revenue with C4.
4. Hard structural caps: max blob, max revisions, mandatory TTL ≤ 180 d.

---

## 8. Threat model

### Actors

| Actor | Capabilities | Primary defeat |
|---|---|---|
| **A1 Passive network** | traffic volume, timing, TLS/JA4 fingerprint | TLS, padding, jitter, onion |
| **A2 Honest-but-curious operator** | all ciphertext, all locators, all IPs, all timing | client-side crypto, OHTTP/onion, per-drop keys |
| **A3 Compelled operator** (warrant/NSL/gag) | A2 + can serve targeted JS | **C6 — only partially defeatable** |
| **A4 Malicious operator** | A3 + equivocation, rollback, silent retention | chain + gossip + transparency logs; equivocation partially undefended |
| **A5 Link recipient** | full plaintext of one drop | nothing — this is the intended grant |
| **A6 Device forensics** | IndexedDB residue, browser history incl. fragments, heap | non-extractable keys, memory-only mode, WebAuthn wrap |
| **A7 Browser vendor sync** | **full URLs including fragments, synced to vendor cloud** | see below — this is badly underrated |
| **A8 Injected script** (XSS, malicious extension) | `location.href`, all in-page keys | strict CSP, sandbox origin, no third-party JS |
| **A9 Traffic-correlation adversary** (global passive) | correlates writes to reads across the anonymity network | out of scope; document it |

### Attack vectors

| ID | Vector | Sev | Control | Residual |
|---|---|---|---|---|
| V-01 | **Operator serves backdoored bundle to a target** | Critical | Code transparency + SW pinning + native/extension client | **High. Unfixable for pure web.** |
| V-02 | **Fragment synced to browser vendor cloud** (Chrome/Firefox/Safari sync full URL) | Critical | Optional passphrase mixed into key derivation → fragment alone is insufficient; warn on share | Medium |
| V-03 | Access-pattern linkage of satchel to drops | High | C1 option C or D | Medium/None depending on choice |
| V-04 | Ciphertext-length leak | Medium | Padmé | Low |
| V-05 | Timestamp/activity fingerprint → timezone, schedule | High | coarse ts, jitter, client-ts default | Medium |
| V-06 | Third-party JS reads `location.hash` | Critical | NFR-02, CSP `default-src 'none'` | Low if enforced |
| V-07 | Stored XSS via rendered Markdown/HTML/SVG content | Critical | Render in **separate sandbox origin**, sandboxed iframe, DOMPurify, no `eval` | Low |
| V-08 | Phishing/malware hosted on your domain | High | sandbox origin, distinct brand, interstitial | Medium |
| V-09 | Link-unfurler (Slack/WhatsApp) prefetch burns a read-once drop | Medium | "click to reveal" interstitial; never burn on GET | Low |
| V-10 | `Referer` leaking drop path to third parties | Medium | `Referrer-Policy: no-referrer`, no third-party requests at all | Low |
| V-11 | Sigil visual-collision / vanity grinding (SSH-randomart, BTC-address class) | Medium | ≥128-bit truncation, full handle on hover, never trust sigil alone | Medium — human factor |
| V-12 | Nonce reuse on edit | Critical | GCM-SIV | Low |
| V-13 | Rollback / fork by operator | High | seq-in-fragment, transparency anchoring | Medium |
| V-14 | Revoked cosigner retains read access | High | rekey + re-encrypt + URL rotation | **Inherent (C7)** |
| V-15 | Anonymous write flood / storage exhaustion | High | Privacy Pass + caps | Low |
| V-16 | Payment record deanonymizes | Critical | blind-signed tokens, or no payment | Low if designed in |
| V-17 | Harvest-now-decrypt-later on satchel/countersign KEM | Medium | PQ hybrid | Low |
| V-18 | Tor `Safest` disables WASM → crypto path fails | Medium | WebCrypto/asm.js fallback | Low |
| V-19 | Signed edit log used as evidence of authorship | High | deniable MACs (C2) | Low if adopted |
| V-20 | CDN/host sees client IP despite "no logs" | Critical | onion + OHTTP with non-colluding entities | Medium (jurisdictional) |

---

## 9. Assumptions your dump makes silently

| ID | Assumption | Verdict |
|---|---|---|
| A-01 | The fragment is a secure channel | **False under A7 and A8.** Mitigate with optional passphrase mixing. |
| A-02 | Encrypting content hides ownership | **False.** Access pattern is the leak (C1). |
| A-03 | "No logs" is enforceable by the operator | **False.** It is a policy over an architecture that still sees IPs (C4). |
| A-04 | Delete means gone | **False** post-share (C8). |
| A-05 | Expiry is a security control | **False.** Advisory only. |
| A-06 | Signatures give attribution without cost | **False.** They destroy deniability (C2). |
| A-07 | Revocation works | **Partially false** (C7). |
| A-08 | Users will retain a 24-word seed | **Historically false at ~every scale.** Design the loss path as the primary path, not the exception. |
| A-09 | The threat model is uniform | **False and unspecified — you must state whether the adversary is a curious operator, a subpoena, or a nation-state with a targeted implant. C6 is survivable against the first two and fatal against the third.** |

---

## 10. Open decisions blocking design freeze

1. **C1 mode**: default D (client-only satchel + export) or C (bucketed, quantify the egress budget)?
2. **Adversary tier**: which of A2/A3/A4 is in scope? This determines whether you need transparency logging and a native client, which are the two most expensive items in the whole plan.
3. **Deniable MACs vs. real signatures for attribution** — this is C2 and it is a one-way door.
4. **Native/extension client**: yes/no. This is the only real answer to V-01.
5. **Onion-first vs. OHTTP-first** clearnet posture; and whether you can actually secure a legally-independent relay operator.
6. **Anonymous rate limiting**: Privacy Pass issuance requires an issuer — who, and does issuance leak?
7. Duress/hidden-slot deniability: I would advise **against**. Fixed-size multi-slot blobs where empty slots are indistinguishable from random are constructible, but the *known capability* of the software to have hidden slots is itself the evidence in a rubber-hose scenario, and it costs you Padmé and a large storage multiple. It is theatre. Say no explicitly rather than leaving it ambiguous.

---

## 11. Constraints this imposes on the Claude Design mockup

The security design dictates specific UI surfaces; hand these to the mockup as hard requirements, not decoration:

- Seed presentation + a **loss-is-permanent** confirmation gate that is not skippable.
- A "Recoverable satchel" toggle with the C1 tradeoff stated in one sentence at the point of decision.
- Share sheet distinguishing **link with key** vs **link without key** (for out-of-band key delivery).
- Revision timeline: sigil, client time, chain-verified badge, hide vs **redact** as visibly different actions.
- Countersign flow: invitation nonce out-of-band, capability scope picker (read/write/delete/delegate), explicit "revocation requires rekeying everything" warning.
- "Delete from server" copy, never "Delete."
- Content rendered in a visually distinct sandbox chrome (V-08).
- A permanent, non-dismissible honesty panel stating C6 in plain language. Every competitor omits this; it is your differentiator and your legal shield.

I can turn this into a versioned spec document with stable requirement IDs if you want to iterate on it outside chat.
