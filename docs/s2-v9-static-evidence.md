# Fubix protocol-v9 static evidence annex
This annex records archive provenance, independently executed checks, exact source excerpts, and executable-model output used by the accompanying review. Line numbers refer to the extracted archive at commit `b05ebcbfeb23fbc6e5eb68df9e9e23f2daa1ae2b`.
## A. Archive and repository provenance
- Archive: `s2.zip`
- SHA-256: `a4f44846adb881616651745c841137722887dca81e8a61a6249e6649eb4c8dce`
- Size: `6034747` bytes
- ZIP members: `1051`
- Duplicate member names: `0`
- Unsafe absolute/parent paths: `0`
- Symbolic-link members: `0`
- Uncompressed bytes: `18094038`
- Compression ratio: `3.12`
- Git HEAD: `b05ebcbfeb23fbc6e5eb68df9e9e23f2daa1ae2b`
- Parent: `1dc27969931fdae8900ace9867c4d790730604a1`
- Subject: `feat: implement protocol v9`
- Git status after verification cleanup: `clean`
- Checked-in WebAssembly SHA-256: `c45b372caacfce7cbc40d8cd47b21bf7ddc441a80d235aff2590fee850d2ed0d`
### Ignored runtime database members included in the handoff ZIP
- `fubix-data/shard-000.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-001.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-002.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-003.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-004.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-005.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-006.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`
- `fubix-data/shard-007.redb` — 1056768 bytes — SHA-256 `cd7f02e0777a503060e739123b367fbacaf28ec168a24adbd9ebacaa27ab9a60`

## B. Verification boundary and command output
The complete command transcript is supplied separately as `fubix-v9-verification-command-output.txt`. Rust/Cargo, Clippy, Miri, RustSec, cargo-deny, TLC, ProVerif, Tamarin, ShellCheck, and wasm-tools were unavailable. Node.js, Python, Java, ZIP/Git checks, syntax checks, the supplied finite model, release-verifier tests, source-export tests, and independent executable abstractions were run.

## C. Source excerpts
### `README.md:1-42`

```text
     1 | # fubix
     2 | 
     3 | fubix is an experimental, capability-addressed encrypted Drop service. Protocol
     4 | v9 integrates the v8 adversarial review and is wire, link, ciphertext,
     5 | cryptographic-domain, endpoint, local-state, and populated-store incompatible
     6 | with every pre-v9 version.
     7 | 
     8 | Do not use this repository for real secrets until protocol v9 has received an
     9 | independent audit, the formal models have been independently executed, and the
    10 | intended release/witness deployment has been reviewed. Passing local tests is
    11 | not an independent security assessment.
    12 | 
    13 | A Drop contains client-encrypted text or small files. The service is not given
    14 | decryption keys, but it still observes traffic and metadata, and the browser
    15 | origin can serve hostile code. There is no account or server-mediated reset.
    16 | Recovery is possible only with the Recovery Key; losing it is permanent.
    17 | 
    18 | ## Security boundaries
    19 | 
    20 | | Property | Current status |
    21 | |---|---|
    22 | | Content encryption | XChaCha20-Poly1305 with a fresh random nonce per seal; pre-v9 envelopes are rejected. |
    23 | | Authorization | Every post-genesis Head mutation carries a persisted proof binding exact signed predecessor/successor manifests, both complete authority vectors, typed Grant/revocation evidence, the required right, semantic transition, and monotonic epochs. Store and client use one policy verifier and replay to the capability-pinned genesis key. |
    24 | | Read sharing | A copied current-state Read Link carries one epoch key. An authenticated full-snapshot cutover opens live state without prior keys and receives no future epoch automatically. |
    25 | | History | Public authenticated child semantics are the single topology authority; encrypted bodies cannot contradict them, and non-repair child relations must match the Head state observed at permit issue. Each semantic CAS consumes exact child/certificate permits, with one active transition reservation per child. |
    26 | | Concurrent edits | A stale sequential writer rebases on the current tips; a genuine race preserves the losing revision as a reachable branch. All 32 reachable tips can be merged or rotated. |
    27 | | Rollback | Every retained checkpoint must match the exact manifest and policy at its generation in the served authorization ancestry; a merely newer alternate fork fails. Rollback-safe repair requires local and independently witnessed ancestors before signing, and readers recheck committed evidence. The no-anchor API is explicitly destructive recovery. |
    28 | | Deletion | Whole-Drop Delete freezes creates and uses the service's authoritative inventory—not a client traversal—to remove persisted and pending children before burying the Head. Cross-shard pending children receive anchor-specific target fences before inventory retirement. No signed status receipt or proof about backups/copies is provided. |
    29 | | Recovery | Recoverable Shelf scans are complete-or-error and are groupable by the service. |
    30 | | Native client | Deterministic manifest v2 binds the clean source commit/tree/repository, workflow hash, toolchain, and every asset. Multi-operator offline Ed25519 verification and two isolated CI-runner rebuild comparisons ship; same-administration CI is not independent. |
    31 | | Browser client | Trusts the origin on every load. No browser setting in fubix removes that trust. |
    32 | | Source address | Visible on direct connections. The repository does not deploy Tor, onion, OHTTP, relay, or operator separation. |
    33 | | Attribution | Audit signs content with a Persona; Group Content Ambiguous is forgeable by any read-key holder; Content Unattributed makes no content-authorship claim. The service still sees the scoped Grant/API publisher in every mode. |
    34 | | Admission | Size-weighted, object-bound BLAKE3 proof of work with one fixed-cost verification. Public listeners are disabled until global storage/egress budgets and one-use admission exist; PoW alone is not claimed as equitable abuse resistance. |
    35 | 
    36 | The service also sees the clear control-anchor that groups a Drop's immutable
    37 | children with its Head. This is an intentional v9 tradeoff: it removes stale
    38 | per-child ACL copies and lets the service enforce current create, expiry, and
    39 | purge authority, but it does not provide within-Drop unlinkability. It also sees
    40 | public semantic topology, current selected revision digests and their count,
    41 | plus the parent/depth shape of the authority graph; it does not receive the keys
    42 | that map revision digests to storage locators.
```
### `docs/IMPLEMENTATION.md:9-66`

```text
     9 | ## Load-bearing invariants
    10 | 
    11 | | Invariant | Enforcement | Regression evidence |
    12 | |---|---|---|
    13 | | Child epoch has one authority | `ChildSemantic.key_epoch` is authenticated and the enclosing header must match. Store CAS compares persisted semantics, permit, transition, current manifest, and control state. | pre-v9 substitution decode test; honest-store stale-child-after-rotation test |
    14 | | Selection lineage is exact | Head state/manifest, child semantics/body, permits, inventory, reservations, transition, and authorization intent all carry the lineage. Ordinary operations require equality; Rotation and Repair advance exactly once. | store lineage tests; executable and TLA+ models |
    15 | | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
    16 | | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
    17 | | Clean clients do not trust server history authorization | `Capability.genesis_authority` is preserved by read attenuation and countersigned Grant delivery. `verify_authorization_chain` follows every proof below semantic Repair/Historical Import boundaries to that exact root signer and checks nondecreasing declared times. | client open/reopen suite; laundering and substituted-genesis regressions |
    18 | | Manifest deltas are operation-exact | `manifest_delta_valid` permits only the cells and policy/epoch counters assigned to each closed `AuthorizedOperation`. | authorization unit suite and store transition tests |
    19 | | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v9 model |
    20 | | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
    21 | | Unanchored repair makes no rollback claim | Separate `open_for_unanchored_destructive_recovery` and `repair_unanchored_destructive` APIs; the safe `repair` method is unavailable without anchors. | damaged-history recovery integration tests |
    22 | | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
    23 | | Public/private topology cannot disagree | Revision and Visibility topology exists in authenticated `ChildSemantic`; dedicated open paths reconstruct and cross-check the encrypted object. | semantic mismatch and transition relation tests |
    24 | | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
    25 | | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; Merge and Rotation require every current tip as parent. | exact 32-tip merge and rotation tests |
    26 | | Grant evidence proves scoped recipient consent | Complete signed Invitation, grantor offer, Invitation-key proof, fresh scoped-key proof, bounded times, one-use claim, and optional Audit Persona evidence are verified. | Grant signature-role, expiry, reuse, and chain tests |
    27 | | There is one authoritative policy view | Every Head commits the canonical service ACL; every non-root entry names verified persisted Grant evidence. Policy and revocation epochs are signed and operation-monotonic. | authority commitment, ghost-authority, revocation, and proof tests |
    28 | | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v9 quota model |
    29 | | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. The per-Grant object cap is 4096; byte and pending caps remain separate. | quota, expiry, collector, large-history, and model tests |
    30 | | Releases bind immutable source | Staging requires clean committed `HEAD`; manifest v2 binds commit, tree, repository, workflow hash, toolchain, epoch, versions, and assets. Source export allowlists roots from `git archive HEAD` and refuses committed caches/databases. | release-policy and clean-export regressions |
    31 | | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
    32 | | Populated legacy state is never reinterpreted | Protocol, endpoint, envelope, link, local-state, release-manifest, store-schema, and cryptographic-domain namespaces are v9. | schema, label uniqueness/suffix, envelope/link, and release tests |
    33 | 
    34 | ## Protocol and deployment truth
    35 | 
    36 | - `PROTOCOL_VERSION` and the store schema are 9. Pre-v9 links, objects,
    37 |   requests, local state, release manifests, and populated stores are rejected;
    38 |   no automatic migration exists.
    39 | - The service sees the control anchor, exact within-Drop membership and public
    40 |   topology, current selections, scoped authority graph, coarse times, and
    41 |   padded sizes. It does not receive plaintext or secret locator/content keys.
    42 | - Authorization proof time is a signed client assertion checked for chain
    43 |   order and Grant validity, not an external trusted timestamp. Alternate valid
    44 |   signed forks require independent checkpoints or witnesses to distinguish.
    45 | - Direct HTTP(S) reveals source and timing. This repository supplies no Tor,
    46 |   onion, OHTTP, independent witness, independent builder, or separated-operator
    47 |   deployment.
    48 | - Delete proves completion only to the honest active store. Signed exact
    49 |   receipts, replica erasure, backup expiry, and recipient-copy erasure are not
    50 |   implemented or remotely provable.
    51 | - Browser code trusts its origin on every load. Native release verification is
    52 |   meaningful only with independently distributed policy and offline key
    53 |   custody. Same-administration CI rebuild jobs are not independent trust roots.
    54 | - The executable v9 model output is checked byte-for-byte. Checksum-pinned TLC
    55 |   1.8.0 exhausts 362,265 generated / 25,876 distinct states at depth 14 with no
    56 |   error. Checksum-pinned ProVerif 2.05 proves both v9 correspondence queries;
    57 |   neither result is inherited from v8.
    58 | 
    59 | ## Operational requirements outside unit tests
    60 | 
    61 | Do not expose the loopback service through a reverse proxy. A public profile
    62 | remains blocked until persistent global storage and egress budgets, one-use or
    63 | prepaid admission, and representative device measurements exist. Sensitive
    64 | deployment also requires an independent audit, artifact provenance, TLS,
    65 | logging, backup and retention review, independent witnesses and pins, and
    66 | independently published formal-tool runs.
```
### `docs/PROTOCOL-v9.md:13-92`

```text
    13 | ## Historical authorization and policy
    14 | 
    15 | Every Head mutation has one immutable `HeadAuthorization`. The proof carries:
    16 | 
    17 | - exact signed predecessor and successor manifests;
    18 | - exact canonical predecessor and successor `ServerAuthority` vectors;
    19 | - the operation, required right, authorizer key, time, epochs, lineage, and
    20 |   preceding proof reference;
    21 | - typed policy evidence: no evidence for an unchanged policy, the complete
    22 |   countersigned `Grant` for one delegation, or the exact Grant identifier for
    23 |   one revocation.
    24 | 
    25 | `fubix-proto::objects::policy_transition_valid` is the shared store/client
    26 | predicate. It requires a single canonical controller root, pins that root
    27 | through exact unchanged records, validates every parent/attenuation/validity
    28 | edge, verifies the new Grant's two-sided evidence and envelope-derived record,
    29 | and permits only the exact operation-specific delta. Non-policy operations
    30 | require byte-for-byte equal authority vectors. Clean replay carries the exact
    31 | successor vector into the next proof and terminates only at the
    32 | capability-pinned genesis key.
    33 | 
    34 | ## Checkpoint ancestry and repair
    35 | 
    36 | A checkpoint commits to an exact generation, signed manifest digest,
    37 | service-visible authority-policy digest, immutable lifetime, observation time,
    38 | and retained witness tree heads. Numeric generation is only a floor check; it
    39 | is not ancestry evidence.
    40 | 
    41 | Open, refresh, Shelf advancement, and anchored repair replay the authorization
    42 | chain and require every retained local, device, and witnessed checkpoint to
    43 | match the exact manifest and policy at its generation. Two different anchors at
    44 | one generation are a fork and fail closed. A higher-generation alternate branch
    45 | also fails, even if it reaches the same genesis and an append-only witness has
    46 | logged both branches. Witness consistency supplements, but never replaces,
    47 | manifest ancestry.
    48 | 
    49 | `RepairEvidence` checkpoints are checked before signing and again by future
    50 | readers against the authenticated authorization-manifest map. If ancestry
    51 | cannot be proved, only the explicitly named unanchored destructive recovery API
    52 | is available; it makes no rollback-safety claim.
    53 | 
    54 | ## Resource agreement
    55 | 
    56 | Semantic history remains independently bounded by `MAX_HISTORY_OBJECTS`.
    57 | Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
    58 | the same bound transactionally when admitting a Head-authorization child, so it
    59 | cannot honestly create a proof chain that clean clients reject for length. The
    60 | obsolete 512-object per-Grant cap is raised to the Drop-wide 4096-object cap;
    61 | Drop-wide object and byte limits, per-Grant byte limits, pending limits, and
    62 | controller reserves remain enforced.
    63 | 
    64 | ## Release provenance and source exports
    65 | 
    66 | Release staging rejects dirty or uncommitted trees and rejects a supplied
    67 | revision that differs from `HEAD`. Manifest version 2 binds the source commit,
    68 | commit-tree identifier, repository, `SOURCE_DATE_EPOCH`, Rust compiler, linker,
    69 | build-workflow SHA-256, package/protocol versions, and every shipped asset.
    70 | Independent rebuilds must compare canonical manifests and asset bytes before
    71 | offline threshold signing.
    72 | 
    73 | `scripts/export-source.sh` exports an explicit set of source roots from
    74 | `git archive HEAD`. It excludes unlisted top-level content and refuses committed
    75 | cache or database paths, so `.git`, untracked work, and operational state do not
    76 | enter the source release.
    77 | 
    78 | ## Formal scope and evidence boundary
    79 | 
    80 | The v9 executable model includes exact mutable policy states, illegal temporary
    81 | policy/root replacement, explicit manifest forks, exact checkpoints, a witness
    82 | that observes both branches, and store/client proof-quota agreement.
    83 | `FubixV9.tla` models policy steps, a branchable manifest graph, retained exact
    84 | anchors, supplemental witnesses, and the shared proof bound. The v9 ProVerif
    85 | model uses the actual stepwise trust shape: historical manifests are signed by
    86 | their operation authorizers and delegation evidence is countersigned by the
    87 | grantor and delegate; it does not assume the root directly signs every proof.
    88 | 
    89 | These models are bounded abstractions, not proofs of the Rust implementation.
    90 | The checked Rust regressions, model-output diffs, release tests, and independent
    91 | tool runs are separate gates. Independent witness and release trust roots still
    92 | have to be distributed outside the service/repository administration boundary.
```
### `crates/fubix-cli/src/main.rs:535-590`

```text
   535 |     let persona = context.persona(scope)?;
   536 | 
   537 |     let options = DropOptions {
   538 |         attribution,
   539 |         lifetime,
   540 |         ..DropOptions::default()
   541 |     };
   542 | 
   543 |     // Local state is opened exactly once. The store takes an exclusive file
   544 |     // lock, so a second handle in the same process fails — and a failure that is
   545 |     // merely logged would silently drop the Shelf entry, which is precisely the
   546 |     // orphan the journal exists to prevent.
   547 |     let mut local = match context.profile() {
   548 |         ShelfProfile::Ephemeral => None,
   549 |         _ => Some(context.local()?),
   550 |     };
   551 | 
   552 |     // §6.2.29: record the intent before the first write, so an interruption
   553 |     // leaves something the user can still reach rather than an invisible orphan.
   554 |     let mut entry = match &local {
   555 |         Some(store) => Some(store.begin("create drop", context.now())?),
   556 |         None => None,
   557 |     };
   558 | 
   559 |     let drop = Drop::create(&context.session, secrets, persona, &document, options).await?;
   560 |     let capability = drop.capability().clone();
   561 | 
   562 |     if let (Some(store), Some(entry)) = (&local, &mut entry) {
   563 |         entry.capability = Some(capability.to_fragment());
   564 |         store.advance(entry, fubix_client::Phase::HeadWritten)?;
   565 |     }
   566 | 
   567 |     if let Some(store) = &mut local {
   568 |         let mut shelf = context.load_shelf(store)?;
   569 |         shelf.record(
   570 |             &capability,
   571 |             drop.head(),
   572 |             drop.head_manifest()?,
   573 |             context.now(),
   574 |         )?;
   575 |         shelf.annotate(scope, document.title.clone(), Vec::new());
   576 |         context.save_shelf(store, &mut shelf).await?;
   577 |         if let Some(entry) = &entry {
   578 |             store.complete(entry)?;
   579 |         }
   580 |     }
   581 | 
   582 |     print!(
   583 |         "{}",
   584 |         render::share(&capability, &context.origin, context.style)
   585 |     );
   586 |     println!();
   587 |     println!(
   588 |         "{}",
   589 |         context.style.dim(&format!(
   590 |             "expires in {} at the latest; the 180-day maximum was fixed when it was created",
```
### `crates/fubix-cli/src/main.rs:637-779`

```text
   637 | async fn edit(context: &Context, link: &str, files: &[PathBuf], stdin_name: &str) -> Result<()> {
   638 |     let mut drop = open_drop(context, link).await?;
   639 |     let existing = drop.document().ok();
   640 |     let document = read_document(
   641 |         files,
   642 |         existing.and_then(|document| document.title),
   643 |         stdin_name,
   644 |     )
   645 |     .await?;
   646 |     let hash = drop.edit(&document).await?;
   647 |     println!(
   648 |         "{}  {}",
   649 |         context
   650 |             .style
   651 |             .accent(&hash.to_hex().chars().take(10).collect::<String>()),
   652 |         context
   653 |             .style
   654 |             .dim(&format!("generation {}", drop.head().generation))
   655 |     );
   656 |     Ok(())
   657 | }
   658 | 
   659 | async fn history(context: &Context, link: &str) -> Result<()> {
   660 |     let drop = open_drop(context, link).await?;
   661 |     print!(
   662 |         "{}",
   663 |         render::history(&drop.history(), context.now(), context.style)
   664 |     );
   665 |     Ok(())
   666 | }
   667 | 
   668 | async fn visibility(
   669 |     context: &Context,
   670 |     link: &str,
   671 |     revision: &str,
   672 |     hide: bool,
   673 |     audience: Audience,
   674 | ) -> Result<()> {
   675 |     let mut drop = open_drop(context, link).await?;
   676 |     let target = resolve_revision(&drop, revision)?;
   677 |     if hide {
   678 |         drop.hide(target, audience).await?;
   679 |         println!(
   680 |             "{}",
   681 |             context.style.warn(
   682 |                 "Hidden from ordinary listings. The ciphertext is still on the service and \
   683 |                  anyone with the key can still read it — `fubix purge` is the command that \
   684 |                  removes bytes."
   685 |             )
   686 |         );
   687 |     } else {
   688 |         drop.restore(target).await?;
   689 |         println!("Restored.");
   690 |     }
   691 |     Ok(())
   692 | }
   693 | 
   694 | async fn merge(context: &Context, link: &str) -> Result<()> {
   695 |     let mut drop = open_drop(context, link).await?;
   696 |     if !drop.is_forked() {
   697 |         println!("Nothing to merge: this Drop has one current version.");
   698 |         return Ok(());
   699 |     }
   700 |     let hash = drop.merge().await?;
   701 |     println!(
   702 |         "{}  {}",
   703 |         context
   704 |             .style
   705 |             .accent(&hash.to_hex().chars().take(10).collect::<String>()),
   706 |         context.style.dim("merged; every branch's version was kept")
   707 |     );
   708 |     Ok(())
   709 | }
   710 | 
   711 | async fn rotate(context: &Context, link: &str) -> Result<()> {
   712 |     let mut drop = open_drop(context, link).await?;
   713 |     let epoch = drop.rotate().await?;
   714 |     println!("Rotated to content epoch {epoch}.");
   715 |     println!(
   716 |         "{}",
   717 |         context.style.dim(
   718 |             "Grants issued from now on reach only this epoch and later ones. Anyone who already \
   719 |              read an earlier revision still has what they read."
   720 |         )
   721 |     );
   722 |     Ok(())
   723 | }
   724 | 
   725 | async fn expiry(context: &Context, link: &str, ttl: &str) -> Result<()> {
   726 |     let mut drop = open_drop(context, link).await?;
   727 |     let requested = context.now().saturating_add(parse_ttl(ttl)?);
   728 |     let granted = drop.set_expiry(requested).await?;
   729 |     println!(
   730 |         "Expires in {}.",
   731 |         render::humanize(granted.saturating_since(context.now()))
   732 |     );
   733 |     if granted < requested {
   734 |         println!(
   735 |             "{}",
   736 |             context.style.dim(
   737 |                 "Clamped to the maximum fixed when this Drop was created; editing never extends it."
   738 |             )
   739 |         );
   740 |     }
   741 |     Ok(())
   742 | }
   743 | 
   744 | async fn purge(context: &Context, link: &str, yes: bool) -> Result<()> {
   745 |     if !yes {
   746 |         return Err(CliError::NotConfirmed(
   747 |             "this removes every revision's ciphertext from the service and cannot be undone; \
   748 |              pass --yes",
   749 |         ));
   750 |     }
   751 |     let mut drop = open_drop(context, link).await?;
   752 |     drop.purge_history().await?;
   753 |     println!("Revision ciphertext removed from the service.");
   754 |     println!("{}", context.style.dim(residual_removal_statement()));
   755 |     Ok(())
   756 | }
   757 | 
   758 | async fn remove(context: &Context, link: &str, yes: bool) -> Result<()> {
   759 |     if !yes {
   760 |         return Err(CliError::NotConfirmed(
   761 |             "this removes the Drop and its history from the service and cannot be undone; \
   762 |              pass --yes",
   763 |         ));
   764 |     }
   765 |     let mut drop = open_drop(context, link).await?;
   766 |     let scope = drop.capability().scope;
   767 |     drop.delete().await?;
   768 | 
   769 |     if context.profile() != ShelfProfile::Ephemeral {
   770 |         let mut local = context.local()?;
   771 |         let mut shelf = context.load_shelf(&mut local)?;
   772 |         shelf.forget(scope);
   773 |         context.save_shelf(&local, &mut shelf).await?;
   774 |     }
   775 | 
   776 |     println!("Removed from the service.");
   777 |     println!("{}", context.style.dim(residual_removal_statement()));
   778 |     Ok(())
   779 | }
```
### `crates/fubix-cli/src/main.rs:862-918`

```text
   862 | async fn shelf(context: &Context, action: ShelfAction) -> Result<()> {
   863 |     match action {
   864 |         ShelfAction::List => {
   865 |             let mut local = context.local()?;
   866 |             let shelf = context.load_shelf(&mut local)?;
   867 |             print!("{}", render::shelf(&shelf, context.now(), context.style));
   868 |             Ok(())
   869 |         }
   870 |         ShelfAction::Recover => {
   871 |             let recovery = context.recovery_key()?;
   872 |             eprintln!(
   873 |                 "{}",
   874 |                 context.style.dim(&format!(
   875 |                     "Probing {} candidate slots. A service watching this scan can group the \
   876 |                      lookups it makes; that is the cost of a recoverable Shelf.",
   877 |                     Shelf::recovery_scan_size()
   878 |                 ))
   879 |             );
   880 |             let report = Shelf::recover(&context.session, recovery, context.now()).await?;
   881 |             let mut recovered = report.into_complete()?;
   882 |             let local = context.local()?;
   883 |             context.save_shelf(&local, &mut recovered).await?;
   884 |             print!(
   885 |                 "{}",
   886 |                 render::shelf(&recovered, context.now(), context.style)
   887 |             );
   888 |             Ok(())
   889 |         }
   890 |         ShelfAction::Prune => {
   891 |             let mut local = context.local()?;
   892 |             let mut shelf = context.load_shelf(&mut local)?;
   893 |             let removed = shelf.prune(context.now());
   894 |             context.save_shelf(&local, &mut shelf).await?;
   895 |             println!("Forgot {removed} Drop(s) that can no longer exist.");
   896 |             Ok(())
   897 |         }
   898 |         ShelfAction::Journal => {
   899 |             let local = context.local()?;
   900 |             let pending = local.pending()?;
   901 |             if pending.is_empty() {
   902 |                 println!("Nothing unfinished.");
   903 |                 return Ok(());
   904 |             }
   905 |             for entry in pending {
   906 |                 println!(
   907 |                     "{}  {}",
   908 |                     context.style.strong(&entry.operation),
   909 |                     context.style.dim(entry.phase.recovery())
   910 |                 );
   911 |                 if let Some(link) = entry.capability {
   912 |                     println!(
   913 |                         "  {}",
   914 |                         context.style.accent(&format!("{}/#{link}", context.origin))
   915 |                     );
   916 |                 }
   917 |             }
   918 |             Ok(())
```
### `crates/fubix-cli/src/main.rs:943-1081`

```text
   943 | fn invite(context: &Context, rights: Rights, ttl: &str, note: &str) -> Result<()> {
   944 |     let roots = context.roots()?;
   945 |     let invitation_id = InvitationId::random()?;
   946 |     let delegate = Delegate::invite(
   947 |         &roots.device_root,
   948 |         invitation_id,
   949 |         Context::SUITE,
   950 |         rights,
   951 |         context.now().saturating_add(parse_ttl(ttl)?),
   952 |         note,
   953 |     );
   954 | 
   955 |     println!("{}", context.style.strong("Invitation"));
   956 |     println!();
   957 |     println!(
   958 |         "  {}",
   959 |         context.style.accent(&envelope::encode(
   960 |             envelope::INVITATION,
   961 |             &delegate.invitation
   962 |         ))
   963 |     );
   964 |     println!();
   965 |     println!(
   966 |         "  fingerprint  {}",
   967 |         context.style.accent(&delegate.fingerprint().label())
   968 |     );
   969 |     println!();
   970 |     println!(
   971 |         "{}",
   972 |         context.style.dim(
   973 |             "Send this to whoever will grant you access, and read the fingerprint to them out of \
   974 |              band. An invitation is not secret, but a substituted one receives the Grant instead \
   975 |              of you."
   976 |         )
   977 |     );
   978 |     Ok(())
   979 | }
   980 | 
   981 | async fn grant(
   982 |     context: &Context,
   983 |     link: &str,
   984 |     invitation: &str,
   985 |     rights: Rights,
   986 |     ttl: &str,
   987 | ) -> Result<()> {
   988 |     let invitation: fubix_proto::objects::Invitation =
   989 |         envelope::decode(envelope::INVITATION, invitation)?;
   990 |     let drop = open_drop(context, link).await?;
   991 | 
   992 |     let terms = OfferTerms {
   993 |         rights,
   994 |         valid_from: Timestamp::EPOCH,
   995 |         valid_until: context.now().saturating_add(parse_ttl(ttl)?),
   996 |         max_delegation_depth: 0,
   997 |         epochs: vec![drop.head().key_epoch],
   998 |     };
   999 |     let grant_id = GrantId::random()?;
  1000 |     let (offer, signature) = drop.offer_grant(&invitation, &terms, grant_id)?;
  1001 |     let signed = envelope::SignedOffer { offer, signature };
  1002 | 
  1003 |     println!("{}", context.style.strong("Grant offer"));
  1004 |     println!();
  1005 |     println!(
  1006 |         "  {}",
  1007 |         context
  1008 |             .style
  1009 |             .accent(&envelope::encode(envelope::OFFER, &signed))
  1010 |     );
  1011 |     println!();
  1012 |     println!(
  1013 |         "{}",
  1014 |         context.style.dim(
  1015 |             "It is not in force until they countersign it and you install the result with \
  1016 |              `fubix countersign`'s output."
  1017 |         )
  1018 |     );
  1019 |     Ok(())
  1020 | }
  1021 | 
  1022 | fn countersign(context: &Context, offer: &str) -> Result<()> {
  1023 |     let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
  1024 |     let roots = context.roots()?;
  1025 |     let invitation = signed.offer.invitation.clone();
  1026 |     let delegate = Delegate::invite(
  1027 |         &roots.device_root,
  1028 |         invitation.invitation_id,
  1029 |         signed.offer.version.suite,
  1030 |         invitation.requested_rights,
  1031 |         invitation.expiry,
  1032 |         invitation.note,
  1033 |     );
  1034 | 
  1035 |     // The Persona is per-Drop, so it can only be derived once the offer's scope
  1036 |     // is known (§12).
  1037 |     let scope = delegate.inspect(&signed.offer)?.scope;
  1038 |     let persona = context.persona(scope)?;
  1039 | 
  1040 |     let (grant, capability) = delegate.countersign(
  1041 |         signed.offer,
  1042 |         signed.signature,
  1043 |         Rights::CONTROLLER,
  1044 |         context.now(),
  1045 |         &persona,
  1046 |     )?;
  1047 | 
  1048 |     println!("{}", context.style.strong("Countersigned"));
  1049 |     println!();
  1050 |     print!(
  1051 |         "{}",
  1052 |         render::share(&capability, &context.origin, context.style)
  1053 |     );
  1054 |     println!();
  1055 |     println!("Send this back so the grantor can install it:");
  1056 |     println!();
  1057 |     println!(
  1058 |         "  {}",
  1059 |         context
  1060 |             .style
  1061 |             .accent(&envelope::encode(envelope::GRANT, &grant))
  1062 |     );
  1063 |     Ok(())
  1064 | }
  1065 | 
  1066 | async fn revoke(context: &Context, link: &str, grant: &str) -> Result<()> {
  1067 |     let grant_id = GrantId::from_base32(grant)
  1068 |         .ok_or_else(|| CliError::Usage("that is not a grant identifier".into()))?;
  1069 |     let mut drop = open_drop(context, link).await?;
  1070 |     drop.revoke_grant(grant_id).await?;
  1071 |     println!("Revoked.");
  1072 |     println!(
  1073 |         "{}",
  1074 |         context.style.warn(
  1075 |             "This stops future writes and future delegation. It does not retract anything they \
  1076 |              have already read, and it does not deny them content they already hold a key for — \
  1077 |              run `fubix rotate` to deny them future content."
  1078 |         )
  1079 |     );
  1080 |     Ok(())
  1081 | }
```
### `crates/fubix-cli/src/main.rs:1087-1113`

```text
  1087 | async fn open_drop<'a>(context: &'a Context, link: &str) -> Result<Drop<'a>> {
  1088 |     let capability = app::capability(link)?;
  1089 |     let persona = context.persona(capability.scope)?;
  1090 |     if context.profile() == ShelfProfile::Ephemeral {
  1091 |         return Drop::open(&context.session, capability, persona)
  1092 |             .await
  1093 |             .map_err(CliError::from);
  1094 |     }
  1095 | 
  1096 |     let mut local = context.local()?;
  1097 |     let mut shelf = context.load_shelf(&mut local)?;
  1098 |     let checkpoint = shelf
  1099 |         .get(capability.scope)
  1100 |         .and_then(|entry| entry.checkpoint.clone());
  1101 |     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
  1102 |         .await
  1103 |         .map_err(CliError::from)?;
  1104 |     // The old checkpoint was enforced before `open_checked` traversed history;
  1105 |     // record and persist the new one before exposing the Drop to the command.
  1106 |     shelf.record(
  1107 |         drop.capability(),
  1108 |         drop.head(),
  1109 |         drop.head_manifest()?,
  1110 |         context.now(),
  1111 |     )?;
  1112 |     local.save_shelf(&shelf)?;
  1113 |     Ok(drop)
```
### `crates/fubix-cli/src/app.rs:123-151`

```text
   123 |     /// Loads the Shelf, creating an empty one if none is stored.
   124 |     ///
   125 |     /// Fails closed: state that is present and does not decrypt is an error, and
   126 |     /// the caller is told how to inspect it rather than having it replaced
   127 |     /// (§6.2.19).
   128 |     pub(crate) fn load_shelf(&self, local: &mut LocalStore) -> Result<Shelf> {
   129 |         if let Some(shelf) = local.load_shelf(self.profile, Some(self.recovery_key()?.roots()))? {
   130 |             return Ok(shelf);
   131 |         }
   132 |         Ok(match self.profile {
   133 |             ShelfProfile::LocalOnly => Shelf::local_only(self.recovery_key()?),
   134 |             ShelfProfile::Recoverable => Shelf::recoverable(self.recovery_key()?),
   135 |             // Ephemeral, and any profile a later build adds: record nothing
   136 |             // rather than record it under the wrong rules.
   137 |             _ => Shelf::ephemeral(),
   138 |         })
   139 |     }
   140 | 
   141 |     /// Saves the Shelf locally and, in the recoverable profile, publishes it.
   142 |     pub(crate) async fn save_shelf(&self, local: &LocalStore, shelf: &mut Shelf) -> Result<()> {
   143 |         local.save_shelf(shelf)?;
   144 |         if self.profile == ShelfProfile::Recoverable {
   145 |             shelf.publish(&self.session).await?;
   146 |             // Persist the post-publish dirty journal. If publishing failed, the
   147 |             // pre-publish save above intentionally leaves every exact slot queued.
   148 |             local.save_shelf(shelf)?;
   149 |         }
   150 |         Ok(())
   151 |     }
```
### `crates/fubix-client/src/drop.rs:1880-1943`

```text
  1880 |                     grant_id: self.grant_id(),
  1881 |                     grant_commitment,
  1882 |                     semantic: None,
  1883 |                 }),
  1884 |                 authorization_ref.locator,
  1885 |                 &locator_key,
  1886 |                 &authorization,
  1887 |             )?;
  1888 |             self.session
  1889 |                 .create(
  1890 |                     ObjectKind::HeadAuthorization,
  1891 |                     authorization_ref.locator,
  1892 |                     authorization_sealed,
  1893 |                     Vec::new(),
  1894 |                     Some((locator, self.head.generation, predecessor.commitment())),
  1895 |                     &signer,
  1896 |                     self.grant_id(),
  1897 |                     self.head.expiry,
  1898 |                 )
  1899 |                 .await?;
  1900 | 
  1901 |             // The authority set is sent only when it actually changed. Sending it on
  1902 |             // every write would make every ordinary edit require management
  1903 |             // authority, since replacing the set is what `DELEGATE` gates — an
  1904 |             // editor would be unable to edit.
  1905 |             let authorities: Option<Vec<ServerAuthority>> = (next.grant_state_hash()
  1906 |                 != self.head.grant_state_hash())
  1907 |             .then(|| next.grants.iter().map(authority_from).collect());
  1908 |             let accepted = self
  1909 |                 .session
  1910 |                 .compare_and_swap(
  1911 |                     operation,
  1912 |                     locator,
  1913 |                     self.head.generation,
  1914 |                     self.head_sealed
  1915 |                         .header
  1916 |                         .head_manifest
  1917 |                         .map(|manifest| manifest.commitment()),
  1918 |                     sealed,
  1919 |                     authorities,
  1920 |                     &signer,
  1921 |                     self.grant_id(),
  1922 |                     next.expiry,
  1923 |                 )
  1924 |                 .await?;
  1925 | 
  1926 |             self.head = next;
  1927 |             self.head.generation = accepted.generation;
  1928 |             self.head.expiry = accepted.expiry;
  1929 |             self.head_sealed = accepted_sealed;
  1930 |             if let Some(locator) = written_transition {
  1931 |                 self.transition_locators.insert(locator);
  1932 |             }
  1933 |             self.authorization_locators
  1934 |                 .insert(authorization_ref.locator);
  1935 |             self.authorization_manifests
  1936 |                 .entry(predecessor.generation)
  1937 |                 .or_insert((predecessor.commitment(), predecessor.authority_commitment));
  1938 |             self.authorization_manifests.insert(
  1939 |                 successor.generation,
  1940 |                 (successor.commitment(), successor.authority_commitment),
  1941 |             );
  1942 |             Ok(accepted.expiry)
  1943 |         })
```
### `crates/fubix-client/src/shelf.rs:185-275`

```text
   185 |     ///
   186 |     /// §6.2.30: a recipient holding only a read capability must be able to record
   187 |     /// the Drop. Requiring a mutation capability, as the reviewed prototype did,
   188 |     /// makes read-only entries impossible and contradicts ordinary Shelf
   189 |     /// semantics.
   190 |     pub fn record(
   191 |         &mut self,
   192 |         capability: &Capability,
   193 |         head: &HeadState,
   194 |         manifest: Digest,
   195 |         now: Timestamp,
   196 |     ) -> Result<()> {
   197 |         if self.profile == ShelfProfile::Ephemeral {
   198 |             return Ok(());
   199 |         }
   200 |         self.verify_observation(head, manifest, capability.scope)?;
   201 |         let head_locator = capability.head_locator()?;
   202 |         let checkpoint = Some(Self::checkpoint(head, manifest, now));
   203 |         let descriptor = if let Some(existing) = self.entries.get(&capability.scope) {
   204 |             if existing.head_locator != head_locator
   205 |                 || existing.absolute_max_expiry != head.absolute_max_expiry
   206 |             {
   207 |                 return Err(ClientError::Tampered);
   208 |             }
   209 |             CatalogDescriptor {
   210 |                 scope: capability.scope,
   211 |                 head_locator,
   212 |                 authority: CatalogAuthority {
   213 |                     rights: capability.rights,
   214 |                     grant_id: capability
   215 |                         .authority
   216 |                         .as_ref()
   217 |                         .map_or(fubix_proto::ids::ROOT_GRANT_ID, |authority| authority.grant),
   218 |                     capability: capability.to_fragment(),
   219 |                 },
   220 |                 title: existing.title.clone(),
   221 |                 tags: existing.tags.clone(),
   222 |                 created_at: existing.created_at,
   223 |                 expiry: head.expiry,
   224 |                 absolute_max_expiry: existing.absolute_max_expiry,
   225 |                 checkpoint,
   226 |             }
   227 |         } else {
   228 |             CatalogDescriptor {
   229 |                 scope: capability.scope,
   230 |                 head_locator,
   231 |                 authority: CatalogAuthority {
   232 |                     rights: capability.rights,
   233 |                     grant_id: capability
   234 |                         .authority
   235 |                         .as_ref()
   236 |                         .map_or(fubix_proto::ids::ROOT_GRANT_ID, |authority| authority.grant),
   237 |                     capability: capability.to_fragment(),
   238 |                 },
   239 |                 title: None,
   240 |                 tags: Vec::new(),
   241 |                 created_at: now.coarse(),
   242 |                 // §6.2.31: both horizons are taken from the Head, never fabricated
   243 |                 // as "now + 180 days" on import.
   244 |                 expiry: head.expiry,
   245 |                 absolute_max_expiry: head.absolute_max_expiry,
   246 |                 checkpoint,
   247 |             }
   248 |         };
   249 |         let created_at = descriptor.created_at;
   250 |         self.entries.insert(capability.scope, descriptor);
   251 |         self.mark_dirty(capability.scope, created_at);
   252 |         Ok(())
   253 |     }
   254 | 
   255 |     /// Updates the local checkpoint after observing a Head.
   256 |     ///
   257 |     /// This is the record that makes a rollback detectable (§5.2.3): a service
   258 |     /// that later serves an older generation contradicts a value this device has
   259 |     /// already written down.
   260 |     pub fn observe(
   261 |         &mut self,
   262 |         head: &HeadState,
   263 |         manifest: Digest,
   264 |         scope: DropScope,
   265 |         now: Timestamp,
   266 |     ) -> Result<()> {
   267 |         self.verify_observation(head, manifest, scope)?;
   268 |         let Some(entry) = self.entries.get_mut(&scope) else {
   269 |             return Ok(());
   270 |         };
   271 |         entry.expiry = head.expiry;
   272 |         entry.checkpoint = Some(Self::checkpoint(head, manifest, now));
   273 |         let created_at = entry.created_at;
   274 |         self.mark_dirty(scope, created_at);
   275 |         Ok(())
```
### `crates/fubix-client/src/shelf.rs:278-436`

```text
   278 |     /// Checks a Head against the prior trusted observation without mutating it.
   279 |     pub fn verify_observation(
   280 |         &self,
   281 |         head: &HeadState,
   282 |         manifest: Digest,
   283 |         scope: DropScope,
   284 |     ) -> Result<()> {
   285 |         let Some(previous) = self
   286 |             .entries
   287 |             .get(&scope)
   288 |             .and_then(|entry| entry.checkpoint.clone())
   289 |         else {
   290 |             return Ok(());
   291 |         };
   292 |         Self::verify_checkpoint(head, manifest, &previous)
   293 |     }
   294 | 
   295 |     /// Checks a freshly authenticated Head against a checkpoint before any
   296 |     /// history reachable from that Head is accepted or rendered.
   297 |     pub fn verify_checkpoint(
   298 |         head: &HeadState,
   299 |         manifest: Digest,
   300 |         previous: &Checkpoint,
   301 |     ) -> Result<()> {
   302 |         Self::verify_checkpoint_floor(head, manifest, previous)?;
   303 |         if head.generation != previous.generation {
   304 |             return Err(ClientError::Verification(
   305 |                 "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
   306 |             ));
   307 |         }
   308 |         Ok(())
   309 |     }
   310 | 
   311 |     /// Checks rollback/witness metadata before the caller authenticates exact
   312 |     /// ancestry through the authorization chain.
   313 |     pub(crate) fn verify_checkpoint_floor(
   314 |         head: &HeadState,
   315 |         manifest: Digest,
   316 |         previous: &Checkpoint,
   317 |     ) -> Result<()> {
   318 |         if head.absolute_max_expiry != previous.absolute_max_expiry {
   319 |             return Err(ClientError::Tampered);
   320 |         }
   321 |         if head.generation < previous.generation {
   322 |             return Err(ClientError::Verification(format!(
   323 |                 "the service returned generation {} for a Drop this device last saw at {}",
   324 |                 head.generation, previous.generation
   325 |             )));
   326 |         }
   327 |         if head.generation == previous.generation
   328 |             && (manifest != previous.manifest_digest
   329 |                 || head.authority_commitment() != previous.authority_commitment)
   330 |         {
   331 |             return Err(ClientError::Verification(
   332 |                 "the service returned a different Head at an already observed generation".into(),
   333 |             ));
   334 |         }
   335 |         for prior_tree_head in &previous.witness_tree_heads {
   336 |             let Some(anchor) = head.witness_anchor else {
   337 |                 return Err(ClientError::Verification(
   338 |                     "the service removed a previously pinned witness receipt".into(),
   339 |                 ));
   340 |             };
   341 |             let Some(receipt) = head
   342 |                 .witnesses
   343 |                 .iter()
   344 |                 .find(|receipt| receipt.tree_head.witness == prior_tree_head.witness)
   345 |             else {
   346 |                 return Err(ClientError::Verification(
   347 |                     "the service removed a previously pinned witness operator".into(),
   348 |                 ));
   349 |             };
   350 |             if !receipt.verify_for(
   351 |                 receipt.manifest_generation,
   352 |                 anchor,
   353 |                 prior_tree_head.witness,
   354 |                 Some(prior_tree_head),
   355 |             ) {
   356 |                 return Err(ClientError::Verification(
   357 |                     "the witness receipt is not consistent with the previously pinned tree head"
   358 |                         .into(),
   359 |                 ));
   360 |             }
   361 |         }
   362 |         Ok(())
   363 |     }
   364 | 
   365 |     /// Advances a Shelf checkpoint from a fully authenticated open Drop.
   366 |     pub fn observe_authenticated(
   367 |         &mut self,
   368 |         drop: &crate::drop::Drop<'_>,
   369 |         now: Timestamp,
   370 |     ) -> Result<()> {
   371 |         let scope = drop.capability().scope;
   372 |         let manifest = drop.head_manifest()?;
   373 |         if let Some(previous) = self
   374 |             .entries
   375 |             .get(&scope)
   376 |             .and_then(|entry| entry.checkpoint.as_ref())
   377 |         {
   378 |             Self::verify_checkpoint_floor(drop.head(), manifest, previous)?;
   379 |             drop.authenticates_checkpoint(previous)?;
   380 |         }
   381 |         let Some(entry) = self.entries.get_mut(&scope) else {
   382 |             return Ok(());
   383 |         };
   384 |         entry.expiry = drop.head().expiry;
   385 |         entry.checkpoint = Some(Self::checkpoint(drop.head(), manifest, now));
   386 |         let created_at = entry.created_at;
   387 |         self.mark_dirty(scope, created_at);
   388 |         Ok(())
   389 |     }
   390 | 
   391 |     fn checkpoint(head: &HeadState, manifest: Digest, now: Timestamp) -> Checkpoint {
   392 |         Checkpoint {
   393 |             generation: head.generation,
   394 |             manifest_digest: manifest,
   395 |             authority_commitment: head.authority_commitment(),
   396 |             absolute_max_expiry: head.absolute_max_expiry,
   397 |             observed_at: now,
   398 |             witness_tree_heads: head
   399 |                 .witnesses
   400 |                 .iter()
   401 |                 .map(|receipt| receipt.tree_head)
   402 |                 .collect(),
   403 |         }
   404 |     }
   405 | 
   406 |     /// Gives a Drop a local title and tags. Never seen by the service.
   407 |     pub fn annotate(&mut self, scope: DropScope, title: Option<String>, tags: Vec<String>) {
   408 |         if let Some(entry) = self.entries.get_mut(&scope) {
   409 |             entry.title = title;
   410 |             entry.tags = tags;
   411 |             let created_at = entry.created_at;
   412 |             self.mark_dirty(scope, created_at);
   413 |         }
   414 |     }
   415 | 
   416 |     /// Folds a descriptor in without overwriting a newer local checkpoint.
   417 |     ///
   418 |     /// Used when merging a recovered Shelf into a live one: the recovered copy
   419 |     /// may be older than what this device has already seen, and a checkpoint that
   420 |     /// moved backwards would disarm the rollback check that depends on it.
   421 |     pub fn merge_entry(&mut self, incoming: CatalogDescriptor) {
   422 |         let keep_local = self
   423 |             .entries
   424 |             .get(&incoming.scope)
   425 |             .and_then(|existing| existing.checkpoint.clone())
   426 |             .zip(incoming.checkpoint.clone())
   427 |             .is_some_and(|(existing, incoming)| existing.generation >= incoming.generation);
   428 |         if keep_local {
   429 |             return;
   430 |         }
   431 |         if let Some(existing) = self.entries.get(&incoming.scope) {
   432 |             self.mark_dirty(existing.scope, existing.created_at);
   433 |         }
   434 |         self.mark_dirty(incoming.scope, incoming.created_at);
   435 |         self.entries.insert(incoming.scope, incoming);
   436 |     }
```
### `crates/fubix-client/src/shelf.rs:461-591`

```text
   461 |     /// Publishes changed slots to the catalog service.
   462 |     ///
   463 |     /// A no-op outside [`ShelfProfile::Recoverable`]: the other two profiles keep
   464 |     /// no server-side catalog at all, which is the whole of what they buy.
   465 |     pub async fn publish(&mut self, session: &Session) -> Result<usize> {
   466 |         if self.profile != ShelfProfile::Recoverable {
   467 |             self.dirty.clear();
   468 |             return Ok(0);
   469 |         }
   470 |         let Some(roots) = self.roots.as_ref() else {
   471 |             return Ok(0);
   472 |         };
   473 | 
   474 |         let mut written = 0;
   475 |         for (address, scopes) in self.dirty.clone() {
   476 |             self.write_slot(session, roots, address, &scopes).await?;
   477 |             self.dirty.remove(&address);
   478 |             written += 1;
   479 |         }
   480 |         Ok(written)
   481 |     }
   482 | 
   483 |     async fn write_slot(
   484 |         &self,
   485 |         session: &Session,
   486 |         roots: &RootKeys,
   487 |         address: SlotAddress,
   488 |         scopes: &BTreeSet<DropScope>,
   489 |     ) -> Result<()> {
   490 |         let locator = address.locator(&roots.locator);
   491 |         let slot_key = address.key(&roots.catalog);
   492 |         let authority = slot_authority(roots, address);
   493 | 
   494 |         let existing = session.fetch(locator).await?;
   495 |         let (mut slot, generation) = if let Some(stored) = &existing {
   496 |             let decoded: CatalogSlot = fubix_proto::objects::open(
   497 |                 &stored.payload,
   498 |                 ObjectKind::CatalogSlot,
   499 |                 locator,
   500 |                 &slot_key,
   501 |             )?;
   502 |             (decoded, stored.generation)
   503 |         } else {
   504 |             // The first mutation creates generation one. Starting from the
   505 |             // public `empty()` value (already generation one) would seal a
   506 |             // brand-new mutable record at generation two.
   507 |             let mut uncreated = CatalogSlot::empty(self.version);
   508 |             uncreated.generation = 0;
   509 |             (uncreated, 0)
   510 |         };
   511 | 
   512 |         for scope in scopes {
   513 |             slot = match self.entries.get(scope) {
   514 |                 Some(descriptor) => slot
   515 |                     .upsert(descriptor.clone())
   516 |                     .map_err(|error| ClientError::Verification(error.to_string()))?,
   517 |                 None => slot.remove(*scope),
   518 |             };
   519 |         }
   520 | 
   521 |         let sealed = fubix_proto::objects::seal(
   522 |             ObjectHeader::new(
   523 |                 self.version,
   524 |                 ObjectKind::CatalogSlot,
   525 |                 0,
   526 |                 Discriminator::from_generation(slot.generation),
   527 |             ),
   528 |             locator,
   529 |             &slot_key,
   530 |             self.padding,
   531 |             existing
   532 |                 .as_ref()
   533 |                 .map_or(0, |stored| stored.payload.stored_len()),
   534 |             &slot,
   535 |         )?;
   536 | 
   537 |         let expiry = session
   538 |             .now()
   539 |             .saturating_add(MAX_LIFETIME.saturating_add(Duration::from_secs(EPOCH_SECS)));
   540 |         let authorities = vec![ServerAuthority {
   541 |             grant_id: fubix_proto::ids::ROOT_GRANT_ID,
   542 |             grant_hash: Digest::default(),
   543 |             envelope: None,
   544 |             parent_grant_hash: None,
   545 |             depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
   546 |             public_key: authority.public(),
   547 |             delegate_persona: Some(authority.public()),
   548 |             rights: Rights::CONTROLLER,
   549 |             valid_from: Timestamp::EPOCH,
   550 |             valid_until: expiry,
   551 |             revoked: false,
   552 |         }];
   553 | 
   554 |         if existing.is_some() {
   555 |             session
   556 |                 .compare_and_swap(
   557 |                     fubix_proto::wire::Operation::CatalogCas,
   558 |                     locator,
   559 |                     generation,
   560 |                     None,
   561 |                     sealed,
   562 |                     Some(authorities),
   563 |                     &authority.signing_key(),
   564 |                     fubix_proto::ids::ROOT_GRANT_ID,
   565 |                     expiry,
   566 |                 )
   567 |                 .await?;
   568 |         } else {
   569 |             session
   570 |                 .create(
   571 |                     ObjectKind::CatalogSlot,
   572 |                     locator,
   573 |                     sealed,
   574 |                     authorities,
   575 |                     None,
   576 |                     &authority.signing_key(),
   577 |                     fubix_proto::ids::ROOT_GRANT_ID,
   578 |                     expiry,
   579 |                 )
   580 |                 .await?;
   581 |         }
   582 |         Ok(())
   583 |     }
   584 | 
   585 |     fn mark_dirty(&mut self, scope: DropScope, created_at: Timestamp) {
   586 |         let Some(roots) = self.roots.as_ref() else {
   587 |             return;
   588 |         };
   589 |         let address = SlotAddress::for_drop(&roots.locator, scope, created_at);
   590 |         self.dirty.entry(address).or_default().insert(scope);
   591 |     }
```
### `crates/fubix-client/src/shelf.rs:607-738`

```text
   607 |     pub async fn recover(
   608 |         session: &Session,
   609 |         recovery: &RecoveryKey,
   610 |         now: Timestamp,
   611 |     ) -> Result<RecoveryReport> {
   612 |         let roots = recovery.roots();
   613 |         let mut shelf = Self::with(ShelfProfile::Recoverable, Some(recovery.roots()));
   614 |         let mut successful_slots = 0usize;
   615 |         let mut confirmed_absences = 0usize;
   616 |         let mut failed_probes = Vec::new();
   617 | 
   618 |         #[cfg(not(target_family = "wasm"))]
   619 |         {
   620 |             let addresses: Vec<SlotAddress> = SlotAddress::recovery_scan(now).collect();
   621 |             for window in addresses.chunks(RECOVERY_CONCURRENCY) {
   622 |                 let mut tasks = tokio::task::JoinSet::new();
   623 |                 for address in window {
   624 |                     let session = session.clone();
   625 |                     let locator = address.locator(&roots.locator);
   626 |                     let key = address.key(&roots.catalog);
   627 |                     let address = *address;
   628 |                     tasks.spawn(async move {
   629 |                         let result = match session.fetch(locator).await {
   630 |                             Ok(None) => ProbeResult::Absent,
   631 |                             Ok(Some(stored)) => match fubix_proto::objects::open::<CatalogSlot>(
   632 |                                 &stored.payload,
   633 |                                 ObjectKind::CatalogSlot,
   634 |                                 locator,
   635 |                                 &key,
   636 |                             ) {
   637 |                                 Ok(slot) => ProbeResult::Slot(slot),
   638 |                                 Err(_) => ProbeResult::Failed(
   639 |                                     RecoveryFailureKind::MalformedOccupiedRecord,
   640 |                                 ),
   641 |                             },
   642 |                             Err(_) => ProbeResult::Failed(RecoveryFailureKind::Transport),
   643 |                         };
   644 |                         (address, result)
   645 |                     });
   646 |                 }
   647 |                 while let Some(joined) = tasks.join_next().await {
   648 |                     match joined {
   649 |                         Ok((_, ProbeResult::Slot(slot))) => {
   650 |                             successful_slots = successful_slots.saturating_add(1);
   651 |                             shelf.absorb(slot, now);
   652 |                         }
   653 |                         Ok((_, ProbeResult::Absent)) => {
   654 |                             confirmed_absences = confirmed_absences.saturating_add(1);
   655 |                         }
   656 |                         Ok((address, ProbeResult::Failed(kind))) => {
   657 |                             failed_probes.push(RecoveryFailure {
   658 |                                 address: Some(address),
   659 |                                 kind,
   660 |                             });
   661 |                         }
   662 |                         Err(_) => failed_probes.push(RecoveryFailure {
   663 |                             address: None,
   664 |                             kind: RecoveryFailureKind::Task,
   665 |                         }),
   666 |                     }
   667 |                 }
   668 |             }
   669 |         }
   670 |         #[cfg(target_family = "wasm")]
   671 |         {
   672 |             // One thread, no runtime, and still concurrent: `join_all` polls a
   673 |             // bounded batch together, so the host issues that many requests at
   674 |             // once. A scan is thousands of round trips; serialising them turns a
   675 |             // core requirement into a minute of waiting.
   676 |             let addresses: Vec<SlotAddress> = SlotAddress::recovery_scan(now).collect();
   677 |             for window in addresses.chunks(RECOVERY_CONCURRENCY) {
   678 |                 let probes = window
   679 |                     .iter()
   680 |                     .map(|address| {
   681 |                         let locator = address.locator(&roots.locator);
   682 |                         let key = address.key(&roots.catalog);
   683 |                         let address = *address;
   684 |                         async move {
   685 |                             let result = match session.fetch(locator).await {
   686 |                                 Ok(None) => ProbeResult::Absent,
   687 |                                 Ok(Some(stored)) => {
   688 |                                     match fubix_proto::objects::open::<CatalogSlot>(
   689 |                                         &stored.payload,
   690 |                                         ObjectKind::CatalogSlot,
   691 |                                         locator,
   692 |                                         &key,
   693 |                                     ) {
   694 |                                         Ok(slot) => ProbeResult::Slot(slot),
   695 |                                         Err(_) => ProbeResult::Failed(
   696 |                                             RecoveryFailureKind::MalformedOccupiedRecord,
   697 |                                         ),
   698 |                                     }
   699 |                                 }
   700 |                                 Err(_) => ProbeResult::Failed(RecoveryFailureKind::Transport),
   701 |                             };
   702 |                             (address, result)
   703 |                         }
   704 |                     })
   705 |                     .collect();
   706 |                 for (address, result) in crate::join::join_all(probes).await {
   707 |                     match result {
   708 |                         ProbeResult::Slot(slot) => {
   709 |                             successful_slots = successful_slots.saturating_add(1);
   710 |                             shelf.absorb(slot, now);
   711 |                         }
   712 |                         ProbeResult::Absent => {
   713 |                             confirmed_absences = confirmed_absences.saturating_add(1);
   714 |                         }
   715 |                         ProbeResult::Failed(kind) => failed_probes.push(RecoveryFailure {
   716 |                             address: Some(address),
   717 |                             kind,
   718 |                         }),
   719 |                     }
   720 |                 }
   721 |             }
   722 |         }
   723 |         Ok(RecoveryReport {
   724 |             shelf,
   725 |             successful_slots,
   726 |             confirmed_absences,
   727 |             failed_probes,
   728 |         })
   729 |     }
   730 | 
   731 |     /// Folds a recovered slot's live descriptors into the Shelf.
   732 |     fn absorb(&mut self, slot: CatalogSlot, now: Timestamp) {
   733 |         for descriptor in slot.descriptors {
   734 |             if descriptor.is_live(now) {
   735 |                 self.entries.insert(descriptor.scope, descriptor);
   736 |             }
   737 |         }
   738 |     }
```
### `crates/fubix-proto/src/objects/catalog.rs:63-143`

```text
    63 | /// The number of live recovery epochs: `ceil(MAX_LIFETIME / EPOCH)`.
    64 | pub const fn catalog_epochs() -> u64 {
    65 |     MAX_LIFETIME_SECS.div_ceil(EPOCH_SECS)
    66 | }
    67 | 
    68 | /// The address of one catalog slot.
    69 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    70 | pub struct SlotAddress {
    71 |     /// Absolute epoch number: whole weeks since the Unix epoch.
    72 |     ///
    73 |     /// Absolute rather than relative to any user-specific origin, so two Shelves
    74 |     /// scanning the same week query the same epoch numbers and the epoch itself
    75 |     /// carries no identifying offset.
    76 |     pub epoch: u64,
    77 |     /// Slot index within the epoch.
    78 |     pub index: u16,
    79 | }
    80 | 
    81 | impl SlotAddress {
    82 |     /// The epoch containing `at`.
    83 |     pub const fn epoch_of(at: Timestamp) -> u64 {
    84 |         at.as_secs() / EPOCH_SECS
    85 |     }
    86 | 
    87 |     /// The slot a Drop created at `created_at` belongs to.
    88 |     ///
    89 |     /// Deterministic in the Drop's scope nonce, so recovery finds it without any
    90 |     /// stored index — and pseudorandom under `K_locator`, so the server cannot
    91 |     /// predict which slot a given Drop will occupy.
    92 |     pub fn for_drop(locator_key: &SymmetricKey, scope: DropScope, created_at: Timestamp) -> Self {
    93 |         let tag = kdf::hmac_sha256(
    94 |             locator_key.expose_slice(),
    95 |             &[b"catalog-index", scope.as_bytes()],
    96 |         );
    97 |         let index = u16::from_be_bytes([tag[0], tag[1]]) % SLOTS_PER_EPOCH;
    98 |         Self {
    99 |             epoch: Self::epoch_of(created_at),
   100 |             index,
   101 |         }
   102 |     }
   103 | 
   104 |     /// The server-visible address of this slot, exactly as §11.2 specifies.
   105 |     pub fn locator(self, locator_key: &SymmetricKey) -> Locator {
   106 |         Locator::from_bytes(kdf::hmac_sha256(
   107 |             locator_key.expose_slice(),
   108 |             &[
   109 |                 labels::CATALOG_SLOT,
   110 |                 &self.epoch.to_be_bytes(),
   111 |                 &self.index.to_be_bytes(),
   112 |             ],
   113 |         ))
   114 |     }
   115 | 
   116 |     /// The content key of this slot, exactly as §11.2 specifies.
   117 |     pub fn key(self, catalog_key: &SymmetricKey) -> SymmetricKey {
   118 |         kdf::derive::<32>(
   119 |             catalog_key,
   120 |             &[
   121 |                 labels::CATALOG_SLOT_KEY,
   122 |                 &self.epoch.to_be_bytes(),
   123 |                 &self.index.to_be_bytes(),
   124 |             ],
   125 |         )
   126 |     }
   127 | 
   128 |     /// Every slot address a recovery scan must probe, given the current time.
   129 |     ///
   130 |     /// The scan covers the live epoch window: a Drop older than the maximum
   131 |     /// lifetime cannot still exist, so its epoch need not be probed.
   132 |     pub fn recovery_scan(now: Timestamp) -> impl Iterator<Item = Self> {
   133 |         let newest = Self::epoch_of(now);
   134 |         let oldest = newest.saturating_sub(catalog_epochs());
   135 |         (oldest..=newest)
   136 |             .flat_map(|epoch| (0..SLOTS_PER_EPOCH).map(move |index| Self { epoch, index }))
   137 |     }
   138 | 
   139 |     /// The number of lookups one full recovery scan performs.
   140 |     pub const fn scan_size() -> u64 {
   141 |         (catalog_epochs() + 1) * SLOTS_PER_EPOCH as u64
   142 |     }
   143 | }
```
### `crates/fubix-proto/src/objects/catalog.rs:285-450`

```text
   285 | impl CatalogDescriptor {
   286 |     /// Whether the Drop can still exist at `now`.
   287 |     pub fn is_live(&self, now: Timestamp) -> bool {
   288 |         !now.is_at_or_after(self.absolute_max_expiry)
   289 |     }
   290 | 
   291 |     /// Time until the Drop is expected to disappear.
   292 |     pub fn time_remaining(&self, now: Timestamp) -> Duration {
   293 |         self.expiry
   294 |             .min(self.absolute_max_expiry)
   295 |             .saturating_since(now)
   296 |     }
   297 | 
   298 |     /// Time until the latest instant this Drop could be made to survive to.
   299 |     pub fn maximum_remaining(&self, now: Timestamp) -> Duration {
   300 |         self.absolute_max_expiry.saturating_since(now)
   301 |     }
   302 | }
   303 | 
   304 | impl Encode for CatalogDescriptor {
   305 |     fn encode(&self, writer: &mut Writer) {
   306 |         let mut map = writer.map(9);
   307 |         self.scope.encode(map.key(1));
   308 |         self.head_locator.encode(map.key(2));
   309 |         self.authority.encode(map.key(3));
   310 |         match &self.title {
   311 |             None => map.key(4).null(),
   312 |             Some(title) => map.key(4).text(title),
   313 |         }
   314 |         {
   315 |             let mut list = map.key(5).array(self.tags.len());
   316 |             for tag in &self.tags {
   317 |                 list.item().text(tag);
   318 |             }
   319 |             list.finish();
   320 |         }
   321 |         self.created_at.encode(map.key(6));
   322 |         self.expiry.encode(map.key(7));
   323 |         self.absolute_max_expiry.encode(map.key(8));
   324 |         match &self.checkpoint {
   325 |             None => map.key(9).null(),
   326 |             Some(checkpoint) => checkpoint.encode(map.key(9)),
   327 |         }
   328 |         map.finish();
   329 |     }
   330 | }
   331 | 
   332 | impl Decode for CatalogDescriptor {
   333 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   334 |         let mut map = reader.map()?;
   335 |         let scope = DropScope::decode(map.key(1)?)?;
   336 |         let head_locator = Locator::decode(map.key(2)?)?;
   337 |         let authority = CatalogAuthority::decode(map.key(3)?)?;
   338 |         let title = map
   339 |             .key(4)?
   340 |             .option(|reader| reader.text_max(MAX_TITLE_LEN).map(str::to_owned))?;
   341 |         let tags = map
   342 |             .key(5)?
   343 |             .array(MAX_TAGS)?
   344 |             .collect(|item| item.text_max(MAX_TAG_LEN).map(str::to_owned))?;
   345 |         let created_at = Timestamp::decode(map.key(6)?)?;
   346 |         let expiry = Timestamp::decode(map.key(7)?)?;
   347 |         let absolute_max_expiry = Timestamp::decode(map.key(8)?)?;
   348 |         let checkpoint = map.key(9)?.option(Checkpoint::decode)?;
   349 |         map.end()?;
   350 |         if expiry > absolute_max_expiry {
   351 |             return Err(codec::CodecError::Invalid(
   352 |                 "a catalog entry's expiry exceeds its own boundary",
   353 |             ));
   354 |         }
   355 |         Ok(Self {
   356 |             scope,
   357 |             head_locator,
   358 |             authority,
   359 |             title,
   360 |             tags,
   361 |             created_at,
   362 |             expiry,
   363 |             absolute_max_expiry,
   364 |             checkpoint,
   365 |         })
   366 |     }
   367 | }
   368 | 
   369 | /// The contents of one catalog slot.
   370 | #[derive(Debug, Clone, PartialEq, Eq)]
   371 | pub struct CatalogSlot {
   372 |     /// Protocol version and algorithm suite.
   373 |     pub version: Version,
   374 |     /// Monotonic generation for compare-and-swap.
   375 |     pub generation: u64,
   376 |     /// The descriptors held in this slot, in canonical order by scope.
   377 |     pub descriptors: Vec<CatalogDescriptor>,
   378 | }
   379 | 
   380 | impl CatalogSlot {
   381 |     /// An empty slot at generation one.
   382 |     pub fn empty(version: Version) -> Self {
   383 |         Self {
   384 |             version,
   385 |             generation: 1,
   386 |             descriptors: Vec::new(),
   387 |         }
   388 |     }
   389 | 
   390 |     /// Inserts or replaces a descriptor, advancing the generation.
   391 |     pub fn upsert(&self, descriptor: CatalogDescriptor) -> Result<Self, CatalogError> {
   392 |         let mut next = self.clone();
   393 |         next.generation = next.generation.saturating_add(1);
   394 |         if let Some(existing) = next
   395 |             .descriptors
   396 |             .iter_mut()
   397 |             .find(|existing| existing.scope == descriptor.scope)
   398 |         {
   399 |             *existing = descriptor;
   400 |         } else {
   401 |             if next.descriptors.len() >= MAX_DESCRIPTORS_PER_SLOT {
   402 |                 return Err(CatalogError::SlotFull);
   403 |             }
   404 |             next.descriptors.push(descriptor);
   405 |         }
   406 |         next.descriptors.sort_unstable_by_key(|entry| entry.scope);
   407 |         Ok(next)
   408 |     }
   409 | 
   410 |     /// Removes a descriptor, advancing the generation.
   411 |     #[must_use]
   412 |     pub fn remove(&self, scope: DropScope) -> Self {
   413 |         let mut next = self.clone();
   414 |         next.generation = next.generation.saturating_add(1);
   415 |         next.descriptors.retain(|entry| entry.scope != scope);
   416 |         next
   417 |     }
   418 | 
   419 |     /// Drops entries whose Drops can no longer exist.
   420 |     #[must_use]
   421 |     pub fn prune(&self, now: Timestamp) -> Self {
   422 |         let mut next = self.clone();
   423 |         next.generation = next.generation.saturating_add(1);
   424 |         next.descriptors.retain(|entry| entry.is_live(now));
   425 |         next
   426 |     }
   427 | 
   428 |     /// Looks up a descriptor by scope.
   429 |     pub fn find(&self, scope: DropScope) -> Option<&CatalogDescriptor> {
   430 |         self.descriptors.iter().find(|entry| entry.scope == scope)
   431 |     }
   432 | 
   433 |     /// Checks the slot's invariants.
   434 |     pub fn validate(&self) -> Result<(), CatalogError> {
   435 |         if self.generation == 0 {
   436 |             return Err(CatalogError::ZeroGeneration);
   437 |         }
   438 |         if self.descriptors.len() > MAX_DESCRIPTORS_PER_SLOT {
   439 |             return Err(CatalogError::SlotFull);
   440 |         }
   441 |         if self
   442 |             .descriptors
   443 |             .windows(2)
   444 |             .any(|pair| pair[0].scope >= pair[1].scope)
   445 |         {
   446 |             return Err(CatalogError::UnorderedDescriptors);
   447 |         }
   448 |         Ok(())
   449 |     }
   450 | }
```
### `crates/fubix-web/src/engine.rs:233-341`

```text
   233 |     /// Opens a Drop from a link.
   234 |     pub fn open(&self, link: &str) -> Result<EngineOperation, ClientError> {
   235 |         let capability = Capability::parse(link)?;
   236 |         let persona = self.persona(capability.scope)?;
   237 |         let checkpoint = self
   238 |             .shelf
   239 |             .get(capability.scope)
   240 |             .and_then(|entry| entry.checkpoint.clone());
   241 |         let session = self.session();
   242 |         Ok(Operation::new(Arc::clone(&self.transport), async move {
   243 |             let drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
   244 |             Ok(OpOutput::Drop(Box::new(snapshot(&drop)?)))
   245 |         }))
   246 |     }
   247 | 
   248 |     /// Appends a revision.
   249 |     pub fn edit(&self, link: &str, document: Document) -> Result<EngineOperation, ClientError> {
   250 |         let capability = Capability::parse(link)?;
   251 |         let persona = self.persona(capability.scope)?;
   252 |         let checkpoint = self
   253 |             .shelf
   254 |             .get(capability.scope)
   255 |             .and_then(|entry| entry.checkpoint.clone());
   256 |         let session = self.session();
   257 |         Ok(Operation::new(Arc::clone(&self.transport), async move {
   258 |             let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
   259 |             drop.edit(&document).await?;
   260 |             Ok(OpOutput::Drop(Box::new(snapshot(&drop)?)))
   261 |         }))
   262 |     }
   263 | 
   264 |     /// Removes a Drop from the service.
   265 |     pub fn remove(&self, link: &str) -> Result<EngineOperation, ClientError> {
   266 |         let capability = Capability::parse(link)?;
   267 |         let scope = capability.scope;
   268 |         let persona = self.persona(scope)?;
   269 |         let checkpoint = self
   270 |             .shelf
   271 |             .get(scope)
   272 |             .and_then(|entry| entry.checkpoint.clone());
   273 |         let session = self.session();
   274 |         Ok(Operation::new(Arc::clone(&self.transport), async move {
   275 |             let mut drop = Drop::open_checked(&session, capability, persona, checkpoint).await?;
   276 |             drop.delete().await?;
   277 |             Ok(OpOutput::Removed { scope })
   278 |         }))
   279 |     }
   280 | 
   281 |     /// Rebuilds the Shelf from the Recovery Key.
   282 |     pub fn recover_shelf(&self) -> Result<EngineOperation, ClientError> {
   283 |         let key = self.recovery.as_ref().ok_or(ClientError::Unauthorized)?;
   284 |         let recovery = RecoveryKey::from_secret(SymmetricKey::new(*key.expose()));
   285 |         let session = self.session();
   286 |         let now = self.now;
   287 |         Ok(Operation::new(Arc::clone(&self.transport), async move {
   288 |             let shelf = Shelf::recover(&session, &recovery, now)
   289 |                 .await?
   290 |                 .into_complete()?;
   291 |             Ok(OpOutput::Recovered(Box::new(shelf)))
   292 |         }))
   293 |     }
   294 | 
   295 |     /// Publishes changed catalog slots.
   296 |     ///
   297 |     /// The operation works on a clone and hands the result back, rather than
   298 |     /// borrowing the engine's own Shelf: a future that outlives a host call
   299 |     /// cannot hold a borrow, and taking the Shelf outright would leave the engine
   300 |     /// empty if the host abandoned the operation. Which slots are dirty is
   301 |     /// in-memory state, so it must travel with the clone — exporting and
   302 |     /// re-importing would silently publish nothing.
   303 |     pub fn publish_shelf(&self) -> Result<EngineOperation, ClientError> {
   304 |         if !self.has_identity() {
   305 |             return Err(ClientError::Unauthorized);
   306 |         }
   307 |         let mut shelf = self.shelf.clone();
   308 |         let session = self.session();
   309 |         Ok(Operation::new(Arc::clone(&self.transport), async move {
   310 |             let slots = shelf.publish(&session).await?;
   311 |             Ok(OpOutput::Published {
   312 |                 slots,
   313 |                 shelf: Box::new(shelf),
   314 |             })
   315 |         }))
   316 |     }
   317 | 
   318 |     /// Applies an operation's side effects to the engine's own state.
   319 |     ///
   320 |     /// Kept out of the operations themselves so that a future never borrows the
   321 |     /// engine, which is what allows an operation to outlive a host call.
   322 |     pub fn apply(&mut self, output: &OpOutput) -> Result<(), ClientError> {
   323 |         match output {
   324 |             OpOutput::Drop(snapshot) => {
   325 |                 self.shelf.record(
   326 |                     &snapshot.capability,
   327 |                     &snapshot.head,
   328 |                     snapshot.head_manifest,
   329 |                     self.now,
   330 |                 )?;
   331 |             }
   332 |             OpOutput::Removed { scope } => self.shelf.forget(*scope),
   333 |             OpOutput::Recovered(shelf) => {
   334 |                 for entry in shelf.entries() {
   335 |                     self.shelf.merge_entry(entry.clone());
   336 |                 }
   337 |             }
   338 |             OpOutput::Published { shelf, .. } => self.shelf = (**shelf).clone(),
   339 |         }
   340 |         Ok(())
   341 |     }
```
### `web/app.js:952-1040`

```text
   952 | async function createDrop() {
   953 |   if (state.files.every((file) => file.text.trim() === "")) {
   954 |     toast("There is nothing to drop yet.", "warn");
   955 |     return;
   956 |   }
   957 |   await guard(async () => {
   958 |     const doc = buildDocument();
   959 |     const ttl = BigInt(state.ttlDays * 86400);
   960 |     const reply = await run(() => wasm.fubix_op_create(state.engine, doc, ttl, 0));
   961 |     adopt(reply.drop);
   962 |     await publish();
   963 |     shareSheet(reply.drop);
   964 |   });
   965 | }
   966 | 
   967 | async function beginEdit(drop) {
   968 |   state.route = "new";
   969 |   state.title = drop.title ?? "";
   970 |   state.files = drop.files.map((file) => ({
   971 |     name: file.name,
   972 |     kind: file.kind === "markdown" ? 1 : 0,
   973 |     label: "",
   974 |     text: file.text ?? "",
   975 |   }));
   976 |   if (state.files.length === 0) state.files = [{ name: "paste.txt", kind: 0, label: "", text: "" }];
   977 |   state.active = 0;
   978 |   const link = drop.link;
   979 |   paint();
   980 | 
   981 |   const foot = document.querySelector(".frame-foot");
   982 |   if (foot) {
   983 |     button(foot, "[ save revision ]", () =>
   984 |       guard(async () => {
   985 |         const doc = buildDocument();
   986 |         const reply = await run(() =>
   987 |           withText(link, (pointer, length) =>
   988 |             wasm.fubix_op_edit(state.engine, pointer, length, doc),
   989 |           ),
   990 |         );
   991 |         adopt(reply.drop);
   992 |         await publish();
   993 |         toast("New revision appended.");
   994 |       }),
   995 |     );
   996 |   }
   997 | }
   998 | 
   999 | async function recoverShelf() {
  1000 |   await guard(async () => {
  1001 |     toast(
  1002 |       `Probing ${state.identity.recoveryScanSize} candidate slots. A service watching this scan can group the lookups it makes.`,
  1003 |       "warn",
  1004 |     );
  1005 |     await run(() => wasm.fubix_op_recover(state.engine));
  1006 |     persistShelf();
  1007 |     refreshShelf();
  1008 |     paint();
  1009 |   });
  1010 | }
  1011 | 
  1012 | async function openLink(link) {
  1013 |   await guard(async () => {
  1014 |     const reply = await run(() =>
  1015 |       withText(link, (pointer, length) => wasm.fubix_op_open(state.engine, pointer, length)),
  1016 |     );
  1017 |     adopt(reply.drop);
  1018 |     await publish();
  1019 |   });
  1020 | }
  1021 | 
  1022 | /**
  1023 |  * Writes the Shelf: sealed into this browser's storage, and — in the recoverable
  1024 |  * profile — into the catalog, which is what makes a clean device recoverable at
  1025 |  * all (§11). Publishing is a separate operation because it is a separate
  1026 |  * privacy decision, and the profile the user chose decides whether it happens.
  1027 |  */
  1028 | async function publish() {
  1029 |   persistShelf();
  1030 |   refreshShelf();
  1031 |   if (state.identity && state.identity.profile === "recoverable") {
  1032 |     try {
  1033 |       await run(() => wasm.fubix_op_publish(state.engine));
  1034 |       persistShelf();
  1035 |       refreshShelf();
  1036 |     } catch (error) {
  1037 |       toast(`The Shelf could not be published: ${String(error.message ?? error)}`, "warn");
  1038 |     }
  1039 |   }
  1040 | }
```
### `crates/fubix-proto/src/objects/grant.rs:51-107`

```text
    51 | /// Largest delegation depth the protocol permits.
    52 | pub const MAX_DELEGATION_DEPTH: u8 = 8;
    53 | /// Largest number of epoch keys one Grant may convey.
    54 | pub const MAX_GRANT_EPOCHS: usize = 64;
    55 | /// Largest number of Grants recorded against one Drop.
    56 | pub const MAX_GRANTS: usize = 256;
    57 | /// Largest note attached to an invitation, in bytes.
    58 | pub const MAX_NOTE_LEN: usize = 256;
    59 | 
    60 | /// What a Grant covers.
    61 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    62 | pub enum TargetScope {
    63 |     /// One Drop, named by its scope nonce.
    64 |     Drop(DropScope),
    65 | }
    66 | 
    67 | impl TargetScope {
    68 |     const fn tag(self) -> u64 {
    69 |         match self {
    70 |             Self::Drop(_) => 1,
    71 |         }
    72 |     }
    73 | }
    74 | 
    75 | impl fmt::Display for TargetScope {
    76 |     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    77 |         match self {
    78 |             Self::Drop(scope) => write!(f, "drop {}", scope.short()),
    79 |         }
    80 |     }
    81 | }
    82 | 
    83 | impl Encode for TargetScope {
    84 |     fn encode(&self, writer: &mut Writer) {
    85 |         let mut map = writer.map(2);
    86 |         map.key(1).uint(self.tag());
    87 |         let value = map.key(2);
    88 |         match self {
    89 |             Self::Drop(scope) => scope.encode(value),
    90 |         }
    91 |         map.finish();
    92 |     }
    93 | }
    94 | 
    95 | impl Decode for TargetScope {
    96 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
    97 |         let mut map = reader.map()?;
    98 |         let tag = map.key(1)?.uint()?;
    99 |         let value = map.key(2)?;
   100 |         let scope = match tag {
   101 |             1 => Self::Drop(DropScope::decode(value)?),
   102 |             _ => return Err(codec::CodecError::Invalid("unknown grant target scope")),
   103 |         };
   104 |         map.end()?;
   105 |         Ok(scope)
   106 |     }
   107 | }
```
### `crates/fubix-store/src/engine.rs:430-451`

```text
   430 | /// How long a recorded request outcome is retained for idempotent replay.
   431 | pub const NONCE_RETENTION: Duration = Duration::from_secs(24 * 3600);
   432 | /// Maximum time between a linearized child authorization and its persistence.
   433 | pub(crate) const CHILD_PERMIT_TTL: Duration = Duration::from_secs(10 * 60);
   434 | /// Maximum immutable children (including pending reservations) per Drop.
   435 | pub(crate) const MAX_DROP_CHILD_OBJECTS: u32 = 4_096;
   436 | /// Maximum immutable ciphertext bytes per Drop.
   437 | pub(crate) const MAX_DROP_CHILD_BYTES: u64 = 256 * 1024 * 1024;
   438 | /// Maximum immutable children attributable to one Grant.
   439 | pub(crate) const MAX_GRANT_CHILD_OBJECTS: u32 = 4_096;
   440 | /// Maximum immutable ciphertext bytes attributable to one Grant.
   441 | pub(crate) const MAX_GRANT_CHILD_BYTES: u64 = 64 * 1024 * 1024;
   442 | /// Maximum outstanding create reservations held by one Grant.
   443 | pub(crate) const MAX_GRANT_PENDING_OBJECTS: u32 = 8;
   444 | /// Capacity unavailable to delegated writers so a controller can repair/delete.
   445 | pub(crate) const CONTROLLER_OBJECT_RESERVE: u32 = 64;
   446 | /// Byte capacity unavailable to delegated writers.
   447 | pub(crate) const CONTROLLER_BYTE_RESERVE: u64 = 8 * 1024 * 1024;
   448 | /// History capacity unavailable to delegated writers.
   449 | pub(crate) const CONTROLLER_HISTORY_RESERVE: u32 = 64;
   450 | 
   451 | #[derive(Debug, Clone, PartialEq, Eq)]
```
### `crates/fubix-store/src/engine.rs:978-1026`

```text
   978 | fn quota_allows(
   979 |     record: &ObjectRecord,
   980 |     usage: GrantUsage,
   981 |     payload_len: u64,
   982 |     history: bool,
   983 |     controller: bool,
   984 | ) -> bool {
   985 |     let drop_object_limit = if controller {
   986 |         MAX_DROP_CHILD_OBJECTS
   987 |     } else {
   988 |         MAX_DROP_CHILD_OBJECTS.saturating_sub(CONTROLLER_OBJECT_RESERVE)
   989 |     };
   990 |     let drop_byte_limit = if controller {
   991 |         MAX_DROP_CHILD_BYTES
   992 |     } else {
   993 |         MAX_DROP_CHILD_BYTES.saturating_sub(CONTROLLER_BYTE_RESERVE)
   994 |     };
   995 |     let history_limit = if controller {
   996 |         MAX_HISTORY_OBJECTS
   997 |     } else {
   998 |         MAX_HISTORY_OBJECTS.saturating_sub(CONTROLLER_HISTORY_RESERVE)
   999 |     };
  1000 |     record
  1001 |         .child_objects
  1002 |         .saturating_add(record.pending_child_objects)
  1003 |         < drop_object_limit
  1004 |         && record
  1005 |             .child_bytes
  1006 |             .saturating_add(record.pending_child_bytes)
  1007 |             .saturating_add(payload_len)
  1008 |             <= drop_byte_limit
  1009 |         && usage.live_objects.saturating_add(usage.pending_objects) < MAX_GRANT_CHILD_OBJECTS
  1010 |         && usage
  1011 |             .live_bytes
  1012 |             .saturating_add(usage.pending_bytes)
  1013 |             .saturating_add(payload_len)
  1014 |             <= MAX_GRANT_CHILD_BYTES
  1015 |         && usage.pending_objects < MAX_GRANT_PENDING_OBJECTS
  1016 |         && (!history
  1017 |             || record
  1018 |                 .history_objects
  1019 |                 .saturating_add(record.pending_history_objects)
  1020 |                 < history_limit)
  1021 | }
  1022 | 
  1023 | const fn authorization_proof_budget(kind: ObjectKind, predecessor_generation: u64) -> bool {
  1024 |     !matches!(kind, ObjectKind::HeadAuthorization)
  1025 |         || predecessor_generation <= MAX_AUTHORIZATION_PROOFS as u64
  1026 | }
```
### `crates/fubix-client/src/drop.rs:1621-1738`

```text
  1621 |     /// Every immutable child address this client observed for the Drop.
  1622 |     pub fn reachable_locators(&self) -> Result<Vec<Locator>> {
  1623 |         let mut locators = self.history_locators()?;
  1624 |         locators.extend(self.head.grants.iter().filter_map(|grant| grant.envelope));
  1625 |         locators.sort_unstable();
  1626 |         locators.dedup();
  1627 |         Ok(locators)
  1628 |     }
  1629 | 
  1630 |     fn history_locators(&self) -> Result<Vec<Locator>> {
  1631 |         let locator_key = self.locator_key()?;
  1632 |         let mut locators: Vec<Locator> = self
  1633 |             .revisions
  1634 |             .keys()
  1635 |             .map(|hash| locator_key.revision(*hash))
  1636 |             .collect();
  1637 |         locators.extend(
  1638 |             self.events
  1639 |                 .iter()
  1640 |                 .map(|event| locator_key.visibility(event.hash())),
  1641 |         );
  1642 |         locators.extend(self.transition_locators.iter().copied());
  1643 |         locators.extend(self.authorization_locators.iter().copied());
  1644 |         locators.extend(self.revisions.values().flat_map(|revision| {
  1645 |             revision
  1646 |                 .body
  1647 |                 .attachments
  1648 |                 .iter()
  1649 |                 .map(|attachment| locator_key.attachment(attachment.digest))
  1650 |         }));
  1651 |         locators.sort_unstable();
  1652 |         locators.dedup();
  1653 |         Ok(locators)
  1654 |     }
  1655 | 
  1656 |     /// Removes the ciphertext of selected revisions, leaving the Drop in place.
  1657 |     ///
  1658 |     /// §13.5: this is the operation that actually removes bytes from the service,
  1659 |     /// as distinct from hiding, which is cosmetic, and from future-key redaction,
  1660 |     /// which affects only recipients added later. It does not reach copies a
  1661 |     /// reader already holds.
  1662 |     pub async fn purge(&mut self, revisions: &[Digest]) -> Result<()> {
  1663 |         self.capability.require(Rights::PURGE)?;
  1664 |         let locator_key = self.locator_key()?;
  1665 |         let targets: Vec<Locator> = revisions
  1666 |             .iter()
  1667 |             .map(|hash| locator_key.revision(*hash))
  1668 |             .collect();
  1669 |         if targets.is_empty() {
  1670 |             return Ok(());
  1671 |         }
  1672 |         self.session
  1673 |             .purge(
  1674 |                 Operation::Purge,
  1675 |                 self.locator()?,
  1676 |                 targets,
  1677 |                 self.head.generation,
  1678 |                 self.head_sealed
  1679 |                     .header
  1680 |                     .head_manifest
  1681 |                     .ok_or(ClientError::Tampered)?
  1682 |                     .commitment(),
  1683 |                 &self.authority_seed()?.signing_key(),
  1684 |                 self.grant_id(),
  1685 |             )
  1686 |             .await
  1687 |             .map(|_| ())
  1688 |     }
  1689 | 
  1690 |     /// Removes the ciphertext of every revision and event, leaving the Drop.
  1691 |     pub async fn purge_history(&mut self) -> Result<()> {
  1692 |         self.capability.require(Rights::PURGE)?;
  1693 |         let targets = self.history_locators()?;
  1694 |         if targets.is_empty() {
  1695 |             return Ok(());
  1696 |         }
  1697 |         self.session
  1698 |             .purge(
  1699 |                 Operation::Purge,
  1700 |                 self.locator()?,
  1701 |                 targets,
  1702 |                 self.head.generation,
  1703 |                 self.head_sealed
  1704 |                     .header
  1705 |                     .head_manifest
  1706 |                     .ok_or(ClientError::Tampered)?
  1707 |                     .commitment(),
  1708 |                 &self.authority_seed()?.signing_key(),
  1709 |                 self.grant_id(),
  1710 |             )
  1711 |             .await
  1712 |             .map(|_| ())
  1713 |     }
  1714 | 
  1715 |     /// Deletes the Drop and every server-inventoried child from active service.
  1716 |     ///
  1717 |     /// A tombstone keeps the locator unusable until the original 180-day boundary
  1718 |     /// (§17), so an old capability cannot recreate the Drop under a fresh
  1719 |     /// lifetime. Nothing here reaches copies a reader already holds.
  1720 |     pub async fn delete(&mut self) -> Result<()> {
  1721 |         self.capability.require(Rights::DELETE)?;
  1722 |         self.session
  1723 |             .purge(
  1724 |                 Operation::Delete,
  1725 |                 self.locator()?,
  1726 |                 Vec::new(),
  1727 |                 self.head.generation,
  1728 |                 self.head_sealed
  1729 |                     .header
  1730 |                     .head_manifest
  1731 |                     .ok_or(ClientError::Tampered)?
  1732 |                     .commitment(),
  1733 |                 &self.authority_seed()?.signing_key(),
  1734 |                 self.grant_id(),
  1735 |             )
  1736 |             .await
  1737 |             .map(|_| ())
  1738 |     }
```
### `crates/fubix-client/tests/protocol.rs:1544-1598`

```text
  1544 | /// §13.5: purge and delete are different operations with different consequences.
  1545 | /// Purging removes revision ciphertext and leaves the Drop; deleting removes it.
  1546 | #[tokio::test]
  1547 | async fn purging_history_is_not_the_same_as_deleting_the_drop() {
  1548 |     let harness = harness();
  1549 |     let (_, secrets, persona) = owner_identity();
  1550 |     let mut drop = Drop::create(
  1551 |         &harness.session,
  1552 |         secrets,
  1553 |         persona,
  1554 |         &document("one"),
  1555 |         DropOptions::default(),
  1556 |     )
  1557 |     .await
  1558 |     .unwrap();
  1559 |     drop.edit(&document("two")).await.unwrap();
  1560 |     let history = drop.reachable_locators().unwrap();
  1561 |     assert!(history.len() >= 2);
  1562 | 
  1563 |     drop.purge_history().await.unwrap();
  1564 | 
  1565 |     // The Drop still exists: its Head is intact and its address is still live.
  1566 |     let head = harness
  1567 |         .session
  1568 |         .fetch(drop.locator().unwrap())
  1569 |         .await
  1570 |         .unwrap();
  1571 |     assert!(head.is_some(), "purging history must not remove the Drop");
  1572 |     // Its revision ciphertext is gone.
  1573 |     for locator in &history {
  1574 |         assert!(
  1575 |             harness.session.fetch(*locator).await.unwrap().is_none(),
  1576 |             "a revision survived a purge"
  1577 |         );
  1578 |     }
  1579 |     // And a reader can no longer reconstruct the content, which is the point.
  1580 |     let reopened = Drop::open(
  1581 |         &harness.session,
  1582 |         drop.capability().clone(),
  1583 |         PersonaKeys::generate().unwrap(),
  1584 |     )
  1585 |     .await;
  1586 |     assert!(matches!(reopened, Err(ClientError::IncompleteHistory)));
  1587 | 
  1588 |     // Deleting then removes the Drop itself.
  1589 |     drop.delete().await.unwrap();
  1590 |     assert!(
  1591 |         harness
  1592 |             .session
  1593 |             .fetch(drop.locator().unwrap())
  1594 |             .await
  1595 |             .unwrap()
  1596 |             .is_none()
  1597 |     );
  1598 | }
```
### `crates/fubix-proto/src/recovery.rs:343-397`

```text
   343 | /// Reconstructs a Recovery Key from `threshold` or more distinct shares.
   344 | pub fn combine(shares: &[Share]) -> Result<RecoveryKey, RecoveryError> {
   345 |     let Some(first) = shares.first() else {
   346 |         return Err(RecoveryError::Shares);
   347 |     };
   348 |     if first.threshold < 2
   349 |         || first.total < first.threshold
   350 |         || shares.len() < usize::from(first.threshold)
   351 |         || shares.len() > usize::from(first.total)
   352 |         || shares.iter().any(|share| {
   353 |             share.split_id != first.split_id
   354 |                 || share.threshold != first.threshold
   355 |                 || share.total != first.total
   356 |                 || share.commitment != first.commitment
   357 |                 || share.index == 0
   358 |                 || share.index > share.total
   359 |         })
   360 |     {
   361 |         return Err(RecoveryError::Shares);
   362 |     }
   363 |     let mut seen = shares.iter().map(|share| share.index).collect::<Vec<_>>();
   364 |     seen.sort_unstable();
   365 |     let count = seen.len();
   366 |     seen.dedup();
   367 |     if seen.len() != count || seen.first() == Some(&0) {
   368 |         return Err(RecoveryError::Shares);
   369 |     }
   370 | 
   371 |     let mut secret = [0u8; 32];
   372 |     for (byte, out) in secret.iter_mut().enumerate() {
   373 |         // Lagrange interpolation at x = 0.
   374 |         let mut accumulator = 0u8;
   375 |         for (position, share) in shares.iter().enumerate() {
   376 |             let mut basis = 1u8;
   377 |             for (other_position, other) in shares.iter().enumerate() {
   378 |                 if position == other_position {
   379 |                     continue;
   380 |                 }
   381 |                 let numerator = other.index; // x_j - 0 = x_j in GF(2^8)
   382 |                 let denominator = gf_add(share.index, other.index);
   383 |                 if denominator == 0 {
   384 |                     return Err(RecoveryError::Shares);
   385 |                 }
   386 |                 basis = gf_mul(basis, gf_div(numerator, denominator));
   387 |             }
   388 |             accumulator = gf_add(accumulator, gf_mul(share.values[byte], basis));
   389 |         }
   390 |         *out = accumulator;
   391 |     }
   392 |     let recovered = RecoveryKey::from_secret(Secret::new(secret));
   393 |     if share_commitment(&recovered) != first.commitment {
   394 |         return Err(RecoveryError::Shares);
   395 |     }
   396 |     Ok(recovered)
   397 | }
```
### `crates/fubix-cli/src/main.rs:501-516`

```text
   501 | fn key_combine(shares: &[String], style: render::Style) -> Result<()> {
   502 |     let parsed = shares
   503 |         .iter()
   504 |         .map(|text| recovery::Share::decode(text))
   505 |         .collect::<core::result::Result<Vec<_>, _>>()?;
   506 |     let key = recovery::combine(&parsed)?;
   507 |     print!("{}", render::recovery_key(&key, style));
   508 |     println!();
   509 |     println!(
   510 |         "{}",
   511 |         style.dim(
   512 |             "If this is not the key you expected, you did not have enough shares: Shamir \
   513 |              reconstruction from too few produces an unrelated value rather than an error."
   514 |         )
   515 |     );
   516 |     Ok(())
```
## D. Independent executable models
### `fubix-v9-catalog-clock-purge-model.py`

```python
#!/usr/bin/env python3
"""Executable abstraction of v9 catalog epoch placement and purge-history liveness."""

EPOCH_SECS = 7 * 24 * 3600
MAX_LIFETIME_SECS = 180 * 24 * 3600
CATALOG_EPOCHS = (MAX_LIFETIME_SECS + EPOCH_SECS - 1) // EPOCH_SECS
SLOT_LIFETIME = MAX_LIFETIME_SECS + EPOCH_SECS


def epoch(t: int) -> int:
    return t // EPOCH_SECS


def scanned(now: int, target_epoch: int) -> bool:
    newest = epoch(now)
    oldest = max(0, newest - CATALOG_EPOCHS)
    return oldest <= target_epoch <= newest


def catalog_clock_case() -> None:
    server_now = 1_800_000_000
    future_skew = 30 * EPOCH_SECS
    client_created_at = server_now + future_skew
    target_epoch = epoch(client_created_at)
    slot_expires = server_now + SLOT_LIFETIME
    first_scan_time = target_epoch * EPOCH_SECS

    print("catalog placement model")
    print("recovery epochs searched:", CATALOG_EPOCHS + 1)
    print("future-skewed slot visible in current scan:", scanned(server_now, target_epoch))
    print("slot expires before its epoch first enters the scan:", slot_expires <= first_scan_time)

    past_skew = 30 * EPOCH_SECS
    old_created_at = server_now - past_skew
    print("past-skewed slot visible in current scan:", scanned(server_now, epoch(old_created_at)))
    print("authenticated canonical creation source available:", "absolute_max_expiry - MAX_LIFETIME")


def purge_case() -> None:
    head_present = True
    required_history_present = True

    # v9 purge_history deletes all history locators but not the Head.
    required_history_present = False
    reopen_succeeds = head_present and required_history_present
    normal_remove_can_start = reopen_succeeds  # CLI remove invokes open_drop first.

    print("purge-history liveness model")
    print("Head remains after purge:", head_present)
    print("required history remains after purge:", required_history_present)
    print("clean client can reopen Drop:", reopen_succeeds)
    print("normal CLI remove path can subsequently start:", normal_remove_can_start)


if __name__ == "__main__":
    catalog_clock_case()
    purge_case()

```
Output:

```text
catalog placement model
recovery epochs searched: 27
future-skewed slot visible in current scan: False
slot expires before its epoch first enters the scan: True
past-skewed slot visible in current scan: False
authenticated canonical creation source available: absolute_max_expiry - MAX_LIFETIME
purge-history liveness model
Head remains after purge: True
required history remains after purge: False
clean client can reopen Drop: False
normal CLI remove path can subsequently start: False

```
### `fubix-v9-catalog-merge-model.py`

```python
#!/usr/bin/env python3
"""Executable abstract model of v9 catalog authority/checkpoint merge semantics."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Descriptor:
    source: str
    generation: int
    manifest: str
    rights: frozenset[str]
    created_epoch: int

CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
READ = frozenset({"read"})


def v9_record(existing: Descriptor, opened_with: Descriptor) -> Descriptor:
    # Shelf::record preserves title/created_at but unconditionally replaces authority/checkpoint.
    return Descriptor("record replacement", opened_with.generation, opened_with.manifest,
                      opened_with.rights, existing.created_epoch)


def v9_merge(existing: Descriptor, incoming: Descriptor) -> Descriptor:
    # merge_entry keeps local iff local generation >= incoming generation.
    return existing if existing.generation >= incoming.generation else incoming


def v9_absorb_in_order(candidates: list[Descriptor]) -> Descriptor:
    # absorb() is a last-writer insert by Drop scope.
    selected = candidates[0]
    for candidate in candidates[1:]:
        selected = candidate
    return selected


def main() -> None:
    control = Descriptor("local control", 20, "A20", CONTROL, 100)
    reader_same_head = Descriptor("opened read link", 20, "A20", READ, 100)
    downgraded = v9_record(control, reader_same_head)
    print("opening Read Link downgrades stored Control:", downgraded.rights == READ)

    local = Descriptor("local control", 20, "A20", CONTROL, 100)
    recovered = Descriptor("recovered read", 21, "A21", READ, 101)
    merged = v9_merge(local, recovered)
    print("higher-generation recovered Read replaces local Control:", merged.rights == READ)

    conflict = Descriptor("conflicting same generation", 20, "B20", READ, 101)
    same_gen = v9_merge(local, conflict)
    print("same-generation manifest conflict is reported:", False)
    print("same-generation conflict silently keeps:", same_gen.source)

    old_slot_control = Descriptor("older slot Control", 25, "A25", CONTROL, 100)
    later_slot_read = Descriptor("later slot Read", 18, "A18", READ, 101)
    recovered_last = v9_absorb_in_order([old_slot_control, later_slot_read])
    print("duplicate-slot recovery can select weaker stale descriptor:", recovered_last.rights == READ)

    corrected_rights = control.rights | reader_same_head.rights
    print("authority-lattice merge retains Control:", corrected_rights == CONTROL)

if __name__ == "__main__":
    main()

```
Output:

```text
opening Read Link downgrades stored Control: True
higher-generation recovered Read replaces local Control: True
same-generation manifest conflict is reported: False
same-generation conflict silently keeps: local control
duplicate-slot recovery can select weaker stale descriptor: True
authority-lattice merge retains Control: True

```
### `fubix-v9-checkpoint-recovery-model.py`

```python
#!/usr/bin/env python3
"""Executable abstract model of v9 checkpoint persistence and catalog recovery rollback."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Checkpoint:
    generation: int
    manifest: str
    policy: str

@dataclass
class Shelf:
    checkpoint: Checkpoint | None


def is_ancestor(anchor: Checkpoint, chain: list[Checkpoint]) -> bool:
    return any(x == anchor for x in chain)


def v9_open(served: Checkpoint, served_chain: list[Checkpoint], persisted: Shelf) -> bool:
    """Models open_checked: exact ancestry is enforced only for the persisted anchor."""
    anchor = persisted.checkpoint
    if anchor is None:
        return True
    return served.generation >= anchor.generation and is_ancestor(anchor, served_chain)


def main() -> None:
    chain = [Checkpoint(i, f"A{i}", "P0") for i in range(1, 12)]
    a10, a11 = chain[9], chain[10]

    # CLI open_drop persists A10 before the mutation. commit() reaches A11, but
    # edit/rotate/revoke/expiry do not persist the successor checkpoint.
    disk = Shelf(a10)
    server_current = a11
    print("post-mutation Head:", server_current.manifest)
    print("persisted Shelf checkpoint:", disk.checkpoint.manifest)

    replayed_chain = chain[:10]  # malicious service rolls the Head back to A10
    accepted = v9_open(a10, replayed_chain, disk)
    print("rollback to pre-mutation Head accepted:", accepted)
    print("successful mutation omitted from accepted ancestry:", a11 not in replayed_chain)

    # CLI `shelf recover` replaces the existing Shelf wholesale. An old but
    # authentic catalog descriptor can therefore lower A10 to A5.
    recovered_old = Shelf(chain[4])
    disk = recovered_old
    old_chain = chain[:5]
    print("checkpoint after replayed recovery:", disk.checkpoint.manifest)
    print("older Head accepted after recovery overwrite:", v9_open(chain[4], old_chain, disk))
    print("previously trusted A10 retained:", is_ancestor(a10, old_chain))

    # Corrected design: persist the exact successor before reporting success;
    # recovered catalog observations never replace local trust anchors until
    # exact ancestry has been verified against all retained anchors.
    corrected = Shelf(a11)
    print("corrected rollback accepted:", v9_open(a10, replayed_chain, corrected))
    recovered_candidate = chain[4]
    merge_allowed = recovered_candidate.generation >= corrected.checkpoint.generation and is_ancestor(
        corrected.checkpoint, old_chain
    )
    print("corrected recovery may replace A11 with A5:", merge_allowed)

if __name__ == "__main__":
    main()

```
Output:

```text
post-mutation Head: A11
persisted Shelf checkpoint: A10
rollback to pre-mutation Head accepted: True
successful mutation omitted from accepted ancestry: True
checkpoint after replayed recovery: A5
older Head accepted after recovery overwrite: True
previously trusted A10 retained: False
corrected rollback accepted: False
corrected recovery may replace A11 with A5: False

```
### `fubix-v9-clean-recovery-freshness-model.py`

```python
#!/usr/bin/env python3
"""Impossibility witness for freshness from one mutable Byzantine catalog with no external anchor."""
from dataclasses import dataclass

@dataclass(frozen=True)
class State:
    generation: int
    manifest: str


def clean_recovery(catalog_checkpoint: State, served_head: State, served_chain: list[State]) -> bool:
    # The encrypted catalog is authentic but mutable. The recovered checkpoint
    # becomes the only anchor on a clean device.
    return catalog_checkpoint == served_head and catalog_checkpoint in served_chain


def main() -> None:
    history = [State(i, f"A{i}") for i in range(1, 11)]
    actual_latest = history[-1]
    replayed = history[4]
    accepted = clean_recovery(replayed, replayed, history[:5])
    print("actual latest state:", actual_latest.manifest)
    print("malicious service replays catalog and Head:", replayed.manifest)
    print("all returned ciphertext/signatures remain authentic:", True)
    print("clean-device recovery accepts replay:", accepted)
    print("omitted later states detectable without another anchor:", False)
    print("required external monotonic evidence:", "witness/latest-root, replica quorum, or offline checkpoint")

if __name__ == "__main__":
    main()

```
Output:

```text
actual latest state: A10
malicious service replays catalog and Head: A5
all returned ciphertext/signatures remain authentic: True
clean-device recovery accepts replay: True
omitted later states detectable without another anchor: False
required external monotonic evidence: witness/latest-root, replica quorum, or offline checkpoint

```
### `fubix-v9-quota-grant-model.py`

```python
#!/usr/bin/env python3
"""Executable arithmetic model for v9 delegated-resource and Grant-slot exhaustion."""
MAX_DROP_CHILD_OBJECTS = 4096
CONTROLLER_OBJECT_RESERVE = 64
MAX_GRANT_CHILD_OBJECTS = 4096
MAX_GRANTS = 256
ROOT_GRANT = 1


def main() -> None:
    delegated_limit = MAX_DROP_CHILD_OBJECTS - CONTROLLER_OBJECT_RESERVE
    one_delegate_capacity = min(delegated_limit, MAX_GRANT_CHILD_OBJECTS)
    print("non-controller Drop object budget:", delegated_limit)
    print("one Grant may consume:", one_delegate_capacity)
    print("other non-controller capacity afterward:", delegated_limit - one_delegate_capacity)
    print("controller emergency reserve:", CONTROLLER_OBJECT_RESERVE)

    non_root_slots = MAX_GRANTS - ROOT_GRANT
    active = non_root_slots
    revoked = active
    reclaimed_by_revocation = 0  # Grant records remain in canonical policy history/state.
    print("non-root Grant slots:", non_root_slots)
    print("slots after creating and revoking all Grants:", MAX_GRANTS - ROOT_GRANT - revoked + reclaimed_by_revocation)
    print("new Grant can be added after revocation churn:", False)

    # One expiry mutation consumes at least one immutable HeadAuthorization.
    toggles_to_block_delegates = delegated_limit
    days = 180
    print("expiry toggles sufficient to consume delegated object budget:", toggles_to_block_delegates)
    print("average toggles/day over 180 days:", round(toggles_to_block_delegates / days, 3))
    print("average interval hours:", round(days * 24 / toggles_to_block_delegates, 3))

if __name__ == "__main__":
    main()

```
Output:

```text
non-controller Drop object budget: 4032
one Grant may consume: 4032
other non-controller capacity afterward: 0
controller emergency reserve: 64
non-root Grant slots: 255
slots after creating and revoking all Grants: 0
new Grant can be added after revocation churn: False
expiry toggles sufficient to consume delegated object budget: 4032
average toggles/day over 180 days: 22.4
average interval hours: 1.071

```
## E. Artifact hashes

Artifact hashes are finalized in `fubix-v9-review-manifest.sha256`.
