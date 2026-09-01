# ASD2 / protocol-v3 static evidence annex

This annex is machine-generated from the uploaded archive. It records source locations and local artifact checks; it does not substitute for semantic review.

## Archive and repository inventory

- `asd2.zip` SHA-256: `3000af6f3aea873f9f6f6a626057f1073d7754c67ab8af97c10d027f82240d8a`
- Extracted files: 114
- UTF-8 source/config/document files scanned: 110
- Rust source files: 72
- JavaScript source files: 4

## Local tool and artifact checks

- `cargo`: `not found`
- `rustc`: `not found`
- `node`: `/opt/nvm/versions/node/v22.16.0/bin/node`
- `wasm-objdump`: `not found`
- `wasm-tools`: `not found`
- `wasmtime`: `not found`
- `unzip -t`: exit `0`
```text
   OK
    testing: docs/fubix-v2-security-review.md   OK
    testing: docs/fubix-nonce-reuse-probe.py   OK
    testing: docs/SECURITY-REMEDIATION-v3.md   OK
    testing: mockup/                  OK
    testing: mockup/uploads/          OK
    testing: mockup/uploads/Screenshot From 2026-08-27 14-55-12.png   OK
    testing: mockup/uploads/claude.md   OK
    testing: mockup/_ds/              OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_adherence.oxlintrc.json   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_ds_bundle.js   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_ds_manifest.json   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/components/   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/components/ui.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/readme.md   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/styles.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/base.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/borders.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/colors.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/fonts.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/motion.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/spacing.css   OK
    testing: mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/tokens/typography.css   OK
    testing: mockup/PasteDrop.dc.html   OK
    testing: mockup/ds-base.js        OK
    testing: mockup/support.js        OK
    testing: scripts/                 OK
    testing: scripts/build-web.sh     OK
    testing: scripts/browser-test.mjs   OK
    testing: web/                     OK
    testing: web/index.html           OK
    testing: web/app.css              OK
    testing: web/app.js               OK
    testing: web/fubix_web.wasm       OK
    testing: web/favicon.svg          OK
    testing: .cargo/                  OK
    testing: .cargo/config.toml       OK
    testing: .github/                 OK
    testing: .github/workflows/       OK
    testing: .github/workflows/security.yml   OK
    testing: Cargo.lock               OK
    testing: Cargo.toml               OK
    testing: deny.toml                OK
    testing: README.md                OK
No errors detected in compressed data of /mnt/data/asd2.zip.
```
- `node --check`: 4/4 passed
- WASM `web/fubix_web.wasm`: 927534 bytes; SHA-256 `fa58cb97990c594a3a6c853d79538b19effca7b45fe07564d9b18ee4d18d7139`; header/version valid: `False`

## Source counters

- Rust `#[test]` attributes: 0
- Rust `unsafe` tokens: 0
- `unwrap(` occurrences in Rust: 743
- `expect(` occurrences in Rust: 17

## Admission / Argon2 parameter handling

### `crates/fubix-cli/src/keyfile.rs:16`

```text
    12 | //! 1. `--recovery-key`, for scripting. It appears in the process table and in
    13 | //!    shell history, and the help text says so.
    14 | //! 2. `$FUBIX_RECOVERY_KEY`, which does not appear in `ps` but is inherited by
    15 | //!    every child process.
    16 | //! 3. A key file, wrapped under an Argon2id passphrase by default. Plaintext
    17 | //!    storage requires the CLI's explicit unsafe opt-out.
    18 | //!
    19 | //! A wrapped key file is not a second factor against someone who has the file and
    20 | //! the passphrase. It raises the cost of an offline attack on a stolen file, and
```

### `crates/fubix-cli/src/keyfile.rs:32`

```text
    28 | use fubix_proto::recovery;
    29 | 
    30 | use crate::error::{CliError, Result};
    31 | 
    32 | /// Argon2id memory cost for a wrapped key file, in kibibytes.
    33 | ///
    34 | /// 256 MiB, as §5 of the reviewed report recommends. It is a real cost on a
    35 | /// low-end phone. The CLI is a desktop tool and uses it by default.
    36 | pub(crate) const WRAP_MEMORY_KIB: u32 = 256 * 1024;
```

### `crates/fubix-cli/src/keyfile.rs:37`

```text
    33 | ///
    34 | /// 256 MiB, as §5 of the reviewed report recommends. It is a real cost on a
    35 | /// low-end phone. The CLI is a desktop tool and uses it by default.
    36 | pub(crate) const WRAP_MEMORY_KIB: u32 = 256 * 1024;
    37 | /// Argon2id passes for a wrapped key file.
    38 | pub(crate) const WRAP_PASSES: u32 = 3;
    39 | 
    40 | const WRAP_AAD: &[u8] = b"fubix/recovery-keyfile-v3";
    41 | 
```

### `crates/fubix-client/src/error.rs:94`

```text
    90 |     Random,
    91 | 
    92 |     /// A proof-of-work challenge could not be solved within the configured budget.
    93 |     #[error("the service asked for more work than this client is configured to do")]
    94 |     AdmissionTooExpensive,
    95 | }
    96 | 
    97 | impl From<CapabilityError> for ClientError {
    98 |     fn from(error: CapabilityError) -> Self {
```

### `crates/fubix-client/src/session.rs:8`

```text
     4 | //! not know what a Drop is. Everything above it — revisions, Heads, Grants, the
     5 | //! Shelf — is built from these five calls, which keeps the surface that touches
     6 | //! the network small enough to audit in one sitting.
     7 | //!
     8 | //! It also owns the admission handshake. §21 makes anonymous admission a
     9 | //! structural requirement, and the resulting two-round-trip flow — attempt,
    10 | //! receive a challenge, solve it, re-attempt — is mechanical, so it is handled
    11 | //! here rather than in every caller.
    12 | 
```

### `crates/fubix-client/src/session.rs:22`

```text
    18 | use fubix_proto::objects::{ObjectKind, SealedObject};
    19 | use fubix_proto::suite::PROTOCOL_VERSION;
    20 | use fubix_proto::time::Timestamp;
    21 | use fubix_proto::wire::{
    22 |     Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
    23 |     QuotaResponse, RejectionCode, RequestContext, ResponseKind, ServerAuthority, StoredObject,
    24 |     MAX_PURGE_TARGETS, PurgeManifest, authority_set_hash, body_hash, endpoint, purge_body,
    25 |     purge_target_set_hash,
    26 | };
```

### `crates/fubix-client/src/session.rs:62`

```text
    58 | ///
    59 | /// A bound rather than a loop: a service under load can raise its difficulty, and
    60 | /// a client that solves whatever it is asked will burn a phone battery without
    61 | /// ever telling its user why. Exceeding the budget is a reported error.
    62 | pub const DEFAULT_ADMISSION_BUDGET: u64 = 1 << 22;
    63 | 
    64 | /// A connection to one service.
    65 | #[derive(Debug, Clone)]
    66 | pub struct Session {
```

### `crates/fubix-client/src/session.rs:69`

```text
    65 | #[derive(Debug, Clone)]
    66 | pub struct Session {
    67 |     transport: Arc<dyn Transport>,
    68 |     clock: Clock,
    69 |     admission_budget: u64,
    70 | }
    71 | 
    72 | impl Session {
    73 |     /// Opens a session over `transport`.
```

### `crates/fubix-client/src/session.rs:75`

```text
    71 | 
    72 | impl Session {
    73 |     /// Opens a session over `transport`.
    74 |     pub fn new(transport: Arc<dyn Transport>) -> Self {
    75 |         Self { transport, clock: Clock::System, admission_budget: DEFAULT_ADMISSION_BUDGET }
    76 |     }
    77 | 
    78 |     /// Replaces the clock, for tests.
    79 |     #[must_use]
```

### `crates/fubix-client/src/session.rs:85`

```text
    81 |         self.clock = clock;
    82 |         self
    83 |     }
    84 | 
    85 |     /// Sets the admission work budget.
    86 |     #[must_use]
    87 |     pub const fn with_admission_budget(mut self, budget: u64) -> Self {
    88 |         self.admission_budget = budget;
    89 |         self
```

### `crates/fubix-client/src/session.rs:107`

```text
   103 |     pub fn origin(&self) -> &str {
   104 |         self.transport.origin()
   105 |     }
   106 | 
   107 |     /// Asks the service what admission currently costs.
   108 |     pub async fn quota(&self) -> Result<QuotaResponse> {
   109 |         exchange(self.transport.as_ref(), endpoint::QUOTA, &QuotaRequest::Quote)
   110 |             .await
   111 |             .map_err(ClientError::from)
```

### `crates/fubix-client/src/session.rs:130`

```text
   126 |             other => Err(unexpected(&other)),
   127 |         }
   128 |     }
   129 | 
   130 |     /// Creates an object, performing the admission handshake if required.
   131 |     #[expect(clippy::too_many_arguments, reason = "creating an object binds its full context")]
   132 |     pub async fn create(
   133 |         &self,
   134 |         kind: ObjectKind,
```

### `crates/fubix-client/src/session.rs:162`

```text
   158 |             request: context.sign(signer),
   159 |             kind,
   160 |             payload,
   161 |             authorities,
   162 |             admission: Admission::None,
   163 |             control_anchor,
   164 |         };
   165 | 
   166 |         let response = call(self.transport.as_ref(), endpoint::CREATE, &request).await?;
```

### `crates/fubix-client/src/session.rs:171`

```text
   167 |         let response = match response {
   168 |             ResponseKind::Challenge(challenge) => {
   169 |                 #[cfg(not(target_family = "wasm"))]
   170 |                 let (challenge, solution) =
   171 |                     solve_admission(challenge, self.admission_budget).await?;
   172 |                 #[cfg(target_family = "wasm")]
   173 |                 let (challenge, solution) = solve_admission(challenge, self.admission_budget)?;
   174 |                 let retried =
   175 |                     CreateRequest { admission: Admission::ProofOfWork { challenge, solution }, ..request };
```

### `crates/fubix-client/src/session.rs:340`

```text
   336 | fn unexpected(response: &ResponseKind) -> ClientError {
   337 |     ClientError::Verification(format!("the service returned an unexpected answer: {response:?}"))
   338 | }
   339 | 
   340 | /// Solves an admission puzzle.
   341 | ///
   342 | /// Natively this runs on a blocking thread: a puzzle at production difficulty is
   343 | /// hundreds of milliseconds of memory-hard work per attempt, and running it on an
   344 | /// async worker would stall every task sharing that thread. On the web there is
```

### `crates/fubix-client/src/session.rs:347`

```text
   343 | /// hundreds of milliseconds of memory-hard work per attempt, and running it on an
   344 | /// async worker would stall every task sharing that thread. On the web there is
   345 | /// one thread and the host is expected to have called this from a worker.
   346 | #[cfg(not(target_family = "wasm"))]
   347 | async fn solve_admission(
   348 |     challenge: pow::Challenge,
   349 |     budget: u64,
   350 | ) -> Result<(pow::Challenge, pow::Solution)> {
   351 |     tokio::task::spawn_blocking(move || {
```

### `crates/fubix-client/src/session.rs:355`

```text
   351 |     tokio::task::spawn_blocking(move || {
   352 |         pow::solve(&challenge, budget).map(|solution| (challenge, solution))
   353 |     })
   354 |     .await
   355 |     .map_err(|_| ClientError::AdmissionTooExpensive)?
   356 |     .ok_or(ClientError::AdmissionTooExpensive)
   357 | }
   358 | 
   359 | /// Solves an admission puzzle inline.
```

### `crates/fubix-client/src/session.rs:361`

```text
   357 | }
   358 | 
   359 | /// Solves an admission puzzle inline.
   360 | #[cfg(target_family = "wasm")]
   361 | fn solve_admission(
   362 |     challenge: pow::Challenge,
   363 |     budget: u64,
   364 | ) -> Result<(pow::Challenge, pow::Solution)> {
   365 |     pow::solve(&challenge, budget)
```

### `crates/fubix-client/tests/protocol.rs:32`

```text
    28 | use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile};
    29 | use fubix_proto::rights::Rights;
    30 | use fubix_proto::suite::{Suite, Version};
    31 | use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    32 | use fubix_server::config::{AdmissionConfig, Config, StorageConfig};
    33 | use fubix_server::{AppState, build_state};
    34 | use http::Request;
    35 | use tower::ServiceExt as _;
    36 | 
```

### `crates/fubix-client/tests/protocol.rs:128`

```text
   124 |             path: directory.path().to_path_buf(),
   125 |             shards: 2,
   126 |             ..StorageConfig::default()
   127 |         },
   128 |         admission: AdmissionConfig {
   129 |             require_admission: true,
   130 |             // Cheap: these tests are about the protocol, not the puzzle.
   131 |             proof_of_work_difficulty: 2,
   132 |             proof_of_work_memory_kib: 32,
```

### `crates/fubix-client/tests/protocol.rs:129`

```text
   125 |             shards: 2,
   126 |             ..StorageConfig::default()
   127 |         },
   128 |         admission: AdmissionConfig {
   129 |             require_admission: true,
   130 |             // Cheap: these tests are about the protocol, not the puzzle.
   131 |             proof_of_work_difficulty: 2,
   132 |             proof_of_work_memory_kib: 32,
   133 |             proof_of_work_passes: 1,
```

### `crates/fubix-proto/src/crypto/pow.rs:1`

```text
     1 | //! Memory-hard proof of work for anonymous admission control.
     2 | //!
     3 | //! §21 requires structural anti-abuse controls for a service that cannot inspect
     4 | //! what it stores. Proof of work is the fallback that needs no issuer, no
     5 | //! attester, and therefore no issuance metadata at all: a client that wants to
```

### `crates/fubix-proto/src/crypto/pow.rs:9`

```text
     5 | //! attester, and therefore no issuance metadata at all: a client that wants to
     6 | //! create an object burns memory and CPU
     7 | //! instead. It is deliberately the weaker of the two admission paths — it taxes
     8 | //! honest phones more than it taxes a botnet — which is why it exists alongside
     9 | //! It is the only anonymous admission mechanism implemented by protocol v3.
    10 | //!
    11 | //! Argon2id is used rather than a hash-iteration puzzle so that the cost gap
    12 | //! between a commodity client and dedicated hardware stays small.
    13 | //!
```

### `crates/fubix-proto/src/crypto/pow.rs:18`

```text
    14 | //! The challenge is stateless: the server derives its seed by MAC-ing the coarse
    15 | //! time bucket under a server secret, so a challenge can be verified without
    16 | //! storing it, and cannot be minted by a client.
    17 | 
    18 | use argon2::{Algorithm, Argon2, Params, Version};
    19 | 
    20 | use crate::codec::{self, Decode, Encode, Reader, Writer};
    21 | 
    22 | /// Default memory cost in kibibytes.
```

### `crates/fubix-proto/src/crypto/pow.rs:26`

```text
    22 | /// Default memory cost in kibibytes.
    23 | pub const DEFAULT_MEMORY_KIB: u32 = 65_536;
    24 | /// Default number of passes.
    25 | pub const DEFAULT_PASSES: u32 = 3;
    26 | /// Default degree of parallelism.
    27 | pub const DEFAULT_LANES: u32 = 1;
    28 | /// Largest difficulty a challenge may demand, in leading zero bits.
    29 | pub const MAX_DIFFICULTY: u8 = 32;
    30 | 
```

### `crates/fubix-proto/src/crypto/pow.rs:38`

```text
    34 |     /// Server-derived seed binding the challenge to a time bucket.
    35 |     pub seed: [u8; 32],
    36 |     /// Required number of leading zero bits in the output.
    37 |     pub difficulty: u8,
    38 |     /// Argon2id memory cost, in kibibytes.
    39 |     pub memory_kib: u32,
    40 |     /// Argon2id pass count.
    41 |     pub passes: u32,
    42 |     /// Argon2id lane count.
```

### `crates/fubix-proto/src/crypto/pow.rs:42`

```text
    38 |     /// Argon2id memory cost, in kibibytes.
    39 |     pub memory_kib: u32,
    40 |     /// Argon2id pass count.
    41 |     pub passes: u32,
    42 |     /// Argon2id lane count.
    43 |     pub lanes: u32,
    44 | }
    45 | 
    46 | impl Challenge {
```

### `crates/fubix-proto/src/crypto/pow.rs:58`

```text
    54 |             lanes: DEFAULT_LANES,
    55 |         }
    56 |     }
    57 | 
    58 |     /// Expected number of Argon2id evaluations to find a solution.
    59 |     pub fn expected_evaluations(&self) -> u64 {
    60 |         1u64.checked_shl(u32::from(self.difficulty)).unwrap_or(u64::MAX)
    61 |     }
    62 | 
```

### `crates/fubix-proto/src/crypto/pow.rs:65`

```text
    61 |     }
    62 | 
    63 |     fn evaluate(&self, nonce: u64) -> Option<[u8; 32]> {
    64 |         let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32)).ok()?;
    65 |         let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    66 |         let mut password = [0u8; 40];
    67 |         let (seed_part, nonce_part) = password.split_at_mut(32);
    68 |         seed_part.copy_from_slice(&self.seed);
    69 |         nonce_part.copy_from_slice(&nonce.to_be_bytes());
```

### `crates/fubix-proto/src/crypto/pow.rs:111`

```text
   107 | 
   108 | /// A candidate solution to a [`Challenge`].
   109 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   110 | pub struct Solution {
   111 |     /// The nonce whose Argon2id output satisfies the difficulty target.
   112 |     pub nonce: u64,
   113 | }
   114 | 
   115 | impl Encode for Solution {
```

### `crates/fubix-proto/src/crypto/pow.rs:146`

```text
   142 |             .map(|_| Solution { nonce })
   143 |     })
   144 | }
   145 | 
   146 | /// Verifies a solution. Costs exactly one Argon2id evaluation.
   147 | pub fn verify(challenge: &Challenge, solution: &Solution) -> bool {
   148 |     challenge.evaluate(solution.nonce).is_some_and(|output| challenge.satisfied_by(&output))
   149 | }
   150 | 
```

### `crates/fubix-proto/src/keys.rs:459`

```text
   455 | }
   456 | 
   457 | /// Wraps a Recovery Key under a user passphrase (§8 rule 8).
   458 | ///
   459 | /// Argon2id with the memory cost the caller chooses; the passphrase *wraps* the
   460 | /// random root, it does not replace it, so passphrase entropy bounds only the
   461 | /// difficulty of unwrapping a stolen local copy, never the strength of `R`.
   462 | pub fn passphrase_wrapping_key(
   463 |     passphrase: &str,
```

### `crates/fubix-proto/src/keys.rs:468`

```text
   464 |     salt: &[u8; 16],
   465 |     memory_kib: u32,
   466 |     passes: u32,
   467 | ) -> Option<SymmetricKey> {
   468 |     use argon2::{Algorithm, Argon2, Params, Version};
   469 |     let params = Params::new(memory_kib, passes, 1, Some(32)).ok()?;
   470 |     let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
   471 |     let mut out = [0u8; 32];
   472 |     // NFKD normalisation of the passphrase, so that canonically equivalent input
```

### `crates/fubix-proto/src/keys.rs:476`

```text
   472 |     // NFKD normalisation of the passphrase, so that canonically equivalent input
   473 |     // typed on different platforms unwraps the same value. §6.2.16 records the
   474 |     // interoperability failure that omitting this causes.
   475 |     let normalized = normalize_nfkd(passphrase);
   476 |     argon2.hash_password_into(normalized.as_bytes(), salt, &mut out).ok()?;
   477 |     Some(kdf::derive::<32>(&Secret::new(out), &[labels::PASSPHRASE_WRAP]))
   478 | }
   479 | 
   480 | /// Unicode NFKD normalisation, applied to every user-typed secret.
```

### `crates/fubix-proto/src/labels.rs:134`

```text
   130 | /// Server-side proof-of-work challenge seed derivation.
   131 | pub const POW_CHALLENGE: &[u8] = b"fubix/pow-challenge-v3";
   132 | /// Local device-state encryption key.
   133 | pub const DEVICE_STATE_KEY: &[u8] = b"fubix/device-state-v3";
   134 | /// Argon2id-wrapped Recovery Key passphrase binding.
   135 | pub const PASSPHRASE_WRAP: &[u8] = b"fubix/passphrase-wrap-v3";
   136 | 
   137 | #[cfg(test)]
   138 | mod tests {
```

### `crates/fubix-proto/src/wire.rs:87`

```text
    83 |     /// Compare-and-swap a mutable object.
    84 |     pub const CAS: &str = "/v3/object/cas";
    85 |     /// Purge ciphertext from active storage.
    86 |     pub const PURGE: &str = "/v3/object/purge";
    87 |     /// Obtain the deployment's proof-of-work admission policy.
    88 |     pub const QUOTA: &str = "/v3/quota/redeem";
    89 | }
    90 | 
    91 | /// The operation a signed request authorises.
```

### `crates/fubix-proto/src/wire.rs:518`

```text
   514 | }
   515 | 
   516 | /// How a create request pays for the storage it consumes (§21).
   517 | #[derive(Debug, Clone, PartialEq, Eq)]
   518 | pub enum Admission {
   519 |     /// A solved memory-hard puzzle. No issuer, therefore no issuance metadata.
   520 |     ProofOfWork {
   521 |         /// The challenge the server issued.
   522 |         challenge: pow::Challenge,
```

### `crates/fubix-proto/src/wire.rs:526`

```text
   522 |         challenge: pow::Challenge,
   523 |         /// The solution.
   524 |         solution: pow::Solution,
   525 |     },
   526 |     /// No admission material; accepted only where the deployment permits it.
   527 |     None,
   528 | }
   529 | 
   530 | impl Admission {
```

### `crates/fubix-proto/src/wire.rs:530`

```text
   526 |     /// No admission material; accepted only where the deployment permits it.
   527 |     None,
   528 | }
   529 | 
   530 | impl Admission {
   531 |     const fn tag(&self) -> u64 {
   532 |         match self {
   533 |             Self::ProofOfWork { .. } => 1,
   534 |             Self::None => 2,
```

### `crates/fubix-proto/src/wire.rs:539`

```text
   535 |         }
   536 |     }
   537 | }
   538 | 
   539 | impl Encode for Admission {
   540 |     fn encode(&self, writer: &mut Writer) {
   541 |         let mut map = writer.map(2);
   542 |         map.key(1).uint(self.tag());
   543 |         let value = map.key(2);
```

### `crates/fubix-proto/src/wire.rs:557`

```text
   553 |         map.finish();
   554 |     }
   555 | }
   556 | 
   557 | impl Decode for Admission {
   558 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   559 |         let mut map = reader.map()?;
   560 |         let tag = map.key(1)?.uint()?;
   561 |         let value = map.key(2)?;
```

### `crates/fubix-proto/src/wire.rs:562`

```text
   558 |     fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
   559 |         let mut map = reader.map()?;
   560 |         let tag = map.key(1)?.uint()?;
   561 |         let value = map.key(2)?;
   562 |         let admission = match tag {
   563 |             1 => {
   564 |                 let mut inner = value.map()?;
   565 |                 let challenge = pow::Challenge::decode(inner.key(1)?)?;
   566 |                 let solution = pow::Solution::decode(inner.key(2)?)?;
```

### `crates/fubix-proto/src/wire.rs:574`

```text
   570 |             2 => {
   571 |                 if value.bytes()?.is_empty() {
   572 |                     Self::None
   573 |                 } else {
   574 |                     return Err(codec::CodecError::Invalid("empty admission carries a payload"));
   575 |                 }
   576 |             }
   577 |             _ => return Err(codec::CodecError::Invalid("unknown admission kind")),
   578 |         };
```

### `crates/fubix-proto/src/wire.rs:577`

```text
   573 |                 } else {
   574 |                     return Err(codec::CodecError::Invalid("empty admission carries a payload"));
   575 |                 }
   576 |             }
   577 |             _ => return Err(codec::CodecError::Invalid("unknown admission kind")),
   578 |         };
   579 |         map.end()?;
   580 |         Ok(admission)
   581 |     }
```

### `crates/fubix-proto/src/wire.rs:587`

```text
   583 | 
   584 | /// A request to the quota endpoint.
   585 | #[derive(Debug, Clone, PartialEq, Eq)]
   586 | pub enum QuotaRequest {
   587 |     /// Ask for the admission cost currently in force.
   588 |     Quote,
   589 | }
   590 | 
   591 | impl Encode for QuotaRequest {
```

## Split Head, cells, generations, commitments

### `crates/fubix-cli/src/main.rs:603`

```text
   599 |     let hash = drop.edit(&document).await?;
   600 |     println!(
   601 |         "{}  {}",
   602 |         context.style.accent(&hash.to_hex().chars().take(10).collect::<String>()),
   603 |         context.style.dim(&format!("generation {}", drop.head().generation))
   604 |     );
   605 |     Ok(())
   606 | }
   607 | 
```

### `crates/fubix-cli/src/main.rs:749`

```text
   745 | 
   746 | async fn status(context: &Context, link: &str) -> Result<()> {
   747 |     let drop = open_drop(context, link).await?;
   748 |     // A cryptographically valid receipt is not enough to claim an independent
   749 |     // witness deployment. This client has a local checkpoint but no configured
   750 |     // out-of-band witness operator/pin.
   751 |     let witness = WitnessState::LocalCheckpoint {
   752 |         generation: drop.head().generation,
   753 |         observed_at: context.now(),
```

### `crates/fubix-cli/src/main.rs:1003`

```text
   999 |     }
  1000 | 
  1001 |     let mut local = context.local()?;
  1002 |     let mut shelf = context.load_shelf(&mut local)?;
  1003 |     let checkpoint = shelf.get(capability.scope).and_then(|entry| entry.checkpoint);
  1004 |     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
  1005 |         .await
  1006 |         .map_err(CliError::from)?;
  1007 |     // The old checkpoint was enforced before `open_checked` traversed history;
```

### `crates/fubix-client/src/drop.rs:27`

```text
    23 | //!
    24 | //! Tampering, reordering, and deletion within the history are detectable, because
    25 | //! each is a hash mismatch. **Withholding the tip is not** (§5.2.3): a service can
    26 | //! serve an older, internally consistent Head, and no amount of hashing inside
    27 | //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
    28 | //! keeps — or an independent witness. The API surfaces both rather than implying
    29 | //! the chain alone is sufficient.
    30 | //!
    31 | //! # Lifetime of the parts
```

### `crates/fubix-client/src/drop.rs:48`

```text
    44 | use fubix_proto::crypto::{Digest, SymmetricKey};
    45 | use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
    46 | use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    47 | use fubix_proto::objects::{
    48 |     AttributionMode, Audience, Checkpoint, Discriminator, Document, DocumentPatch, GrantRecord,
    49 |     HeadChange, HeadState, ObjectHeader, ObjectKind, PayloadKind, Revision, RevisionBody,
    50 |     SealedObject, VisibilityBody, VisibilityEvent,
    51 | };
    52 | use fubix_proto::padding::Profile;
```

### `crates/fubix-client/src/drop.rs:75`

```text
    71 | /// §13.6: a patch chain must be capped, or reconstructing the current document
    72 | /// costs a fetch per revision. Sixteen keeps the worst-case read at seventeen
    73 | /// fetches while still saving most of the storage a snapshot-per-revision design
    74 | /// would spend.
    75 | pub const DEFAULT_CHECKPOINT_INTERVAL: usize = 16;
    76 | 
    77 | /// How a new Drop is configured.
    78 | #[derive(Debug, Clone)]
    79 | pub struct DropOptions {
```

### `crates/fubix-client/src/drop.rs:89`

```text
    85 |     pub padding: Profile,
    86 |     /// The requested lifetime, clamped to the protocol maximum.
    87 |     pub lifetime: Duration,
    88 |     /// Revisions between full snapshots.
    89 |     pub checkpoint_interval: usize,
    90 | }
    91 | 
    92 | impl Default for DropOptions {
    93 |     fn default() -> Self {
```

### `crates/fubix-client/src/drop.rs:99`

```text
    95 |             version: Version::CURRENT,
    96 |             attribution: AttributionMode::Audit,
    97 |             padding: Profile::PowerOfTwo,
    98 |             lifetime: Duration::from_days(30),
    99 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   100 |         }
   101 |     }
   102 | }
   103 | 
```

### `crates/fubix-client/src/drop.rs:259`

```text
   255 |         Self::open_checked(session, capability, persona, None).await
   256 |     }
   257 | 
   258 |     /// Opens a Drop only after comparing its Head with a locally pinned
   259 |     /// checkpoint. The check happens before following any history links.
   260 |     pub async fn open_checked(
   261 |         session: &'a Session,
   262 |         capability: Capability,
   263 |         persona: PersonaKeys,
```

### `crates/fubix-client/src/drop.rs:267`

```text
   263 |         persona: PersonaKeys,
   264 |         checkpoint: Option<Checkpoint>,
   265 |     ) -> Result<Self> {
   266 |         let (head, head_sealed) = fetch_head(session, &capability).await?;
   267 |         if let Some(previous) = checkpoint {
   268 |             crate::shelf::Shelf::verify_checkpoint(&head, &previous)?;
   269 |         }
   270 |         let options = DropOptions {
   271 |             version: head.version,
```

### `crates/fubix-client/src/drop.rs:275`

```text
   271 |             version: head.version,
   272 |             attribution: head.attribution,
   273 |             padding: head.padding,
   274 |             lifetime: head.expiry.saturating_since(session.now()),
   275 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   276 |         };
   277 |         let mut drop = Self {
   278 |             session,
   279 |             capability,
```

### `crates/fubix-client/src/drop.rs:296`

```text
   292 |     /// Re-reads the Head and the history.
   293 |     pub async fn refresh(&mut self) -> Result<()> {
   294 |         let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
   295 |         if head.absolute_max_expiry != self.head.absolute_max_expiry
   296 |             || head.generation < self.head.generation
   297 |             || (head.generation == self.head.generation
   298 |                 && head.checkpoint_digest() != self.head.checkpoint_digest())
   299 |         {
   300 |             return Err(ClientError::Tampered);
```

### `crates/fubix-client/src/drop.rs:297`

```text
   293 |     pub async fn refresh(&mut self) -> Result<()> {
   294 |         let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
   295 |         if head.absolute_max_expiry != self.head.absolute_max_expiry
   296 |             || head.generation < self.head.generation
   297 |             || (head.generation == self.head.generation
   298 |                 && head.checkpoint_digest() != self.head.checkpoint_digest())
   299 |         {
   300 |             return Err(ClientError::Tampered);
   301 |         }
```

### `crates/fubix-client/src/drop.rs:431`

```text
   427 |         // A patch when there is a single parent and a recent snapshot; a snapshot
   428 |         // otherwise, so that reconstruction never walks an unbounded chain.
   429 |         let (kind, payload) = match (&base, parents.len()) {
   430 |             (Some(base_document), 1)
   431 |                 if self.patch_chain_length(parents[0]) < self.options.checkpoint_interval =>
   432 |             {
   433 |                 let patch = DocumentPatch::between(base_document, document);
   434 |                 (PayloadKind::Patch, patch.to_canonical())
   435 |             }
```

### `crates/fubix-client/src/drop.rs:841`

```text
   837 |             .purge(
   838 |                 Operation::Purge,
   839 |                 self.locator()?,
   840 |                 targets,
   841 |                 self.head.generation,
   842 |                 &self.authority_seed()?.signing_key(),
   843 |                 self.grant_id(),
   844 |             )
   845 |             .await
```

### `crates/fubix-client/src/drop.rs:861`

```text
   857 |             .purge(
   858 |                 Operation::Purge,
   859 |                 self.locator()?,
   860 |                 targets,
   861 |                 self.head.generation,
   862 |                 &self.authority_seed()?.signing_key(),
   863 |                 self.grant_id(),
   864 |             )
   865 |             .await
```

### `crates/fubix-client/src/drop.rs:882`

```text
   878 |             .purge(
   879 |                 Operation::Delete,
   880 |                 self.locator()?,
   881 |                 targets,
   882 |                 self.head.generation,
   883 |                 &self.authority_seed()?.signing_key(),
   884 |                 self.grant_id(),
   885 |             )
   886 |             .await
```

### `crates/fubix-client/src/drop.rs:925`

```text
   921 |             .session
   922 |             .compare_and_swap(
   923 |                 operation,
   924 |                 locator,
   925 |                 self.head.generation,
   926 |                 sealed,
   927 |                 authorities,
   928 |                 &self.authority_seed()?.signing_key(),
   929 |                 self.grant_id(),
```

### `crates/fubix-client/src/drop.rs:935`

```text
   931 |             )
   932 |             .await?;
   933 | 
   934 |         self.head = next;
   935 |         self.head.generation = accepted.generation;
   936 |         self.head.expiry = accepted.expiry;
   937 |         self.head_sealed = accepted_sealed;
   938 |         Ok(accepted.expiry)
   939 |     }
```

### `crates/fubix-client/src/drop.rs:1147`

```text
  1143 |     let stored: StoredObject = session.fetch(locator).await?.ok_or(ClientError::Unavailable)?;
  1144 |     let locator_key = capability.content.locator_key()?;
  1145 |     let head = fubix_proto::objects::open_head(&stored.payload, locator, &locator_key)?;
  1146 | 
  1147 |     // The service reports the generation it holds; the Head reports the
  1148 |     // generation it was sealed at. A mismatch means one of them is lying, and
  1149 |     // the client refuses rather than picking a winner.
  1150 |     if head.generation != stored.generation
  1151 |         || head.absolute_max_expiry != stored.absolute_max_expiry
```

### `crates/fubix-client/src/drop.rs:1154`

```text
  1150 |     if head.generation != stored.generation
  1151 |         || head.absolute_max_expiry != stored.absolute_max_expiry
  1152 |         || stored.kind != ObjectKind::Head
  1153 |         || stored.payload.header.kind != ObjectKind::Head
  1154 |         || stored.payload.header.discriminator != Discriminator::from_generation(stored.generation)
  1155 |         || stored.payload.header.key_epoch != head.key_epoch
  1156 |     {
  1157 |         return Err(ClientError::Tampered);
  1158 |     }
```

### `crates/fubix-client/src/lib.rs:39`

```text
    35 | //! ## What it cannot do
    36 | //!
    37 | //! It cannot make a hostile application origin safe (§5.1.3). It cannot detect a
    38 | //! service that withholds the newest Head from a device that has never seen this
    39 | //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
    40 | //! keeps, or an independent witness. It cannot retract plaintext a reader already
    41 | //! holds (§15.6). Each of these is stated at the API that would otherwise seem to
    42 | //! promise it.
    43 | 
```

### `crates/fubix-client/src/session.rs:148`

```text
   144 |         let context = RequestContext {
   145 |             protocol_version: PROTOCOL_VERSION,
   146 |             operation: Operation::Create,
   147 |             locator,
   148 |             expected_generation: 0,
   149 |             request_nonce: RequestNonce::random()?,
   150 |             body_hash: body_hash(&body),
   151 |             authority_set_hash: authority_set_hash(Some(&authorities)),
   152 |             requested_expiry,
```

### `crates/fubix-client/src/session.rs:183`

```text
   179 |         };
   180 |         accepted(response)
   181 |     }
   182 | 
   183 |     /// Replaces a mutable object at an expected generation.
   184 |     #[expect(clippy::too_many_arguments, reason = "a signed mutation binds eight distinct fields")]
   185 |     pub async fn compare_and_swap(
   186 |         &self,
   187 |         operation: Operation,
```

### `crates/fubix-client/src/session.rs:189`

```text
   185 |     pub async fn compare_and_swap(
   186 |         &self,
   187 |         operation: Operation,
   188 |         locator: Locator,
   189 |         expected_generation: u64,
   190 |         payload: SealedObject,
   191 |         authorities: Option<Vec<ServerAuthority>>,
   192 |         signer: &SigningKey,
   193 |         grant: GrantId,
```

### `crates/fubix-client/src/session.rs:201`

```text
   197 |         let context = RequestContext {
   198 |             protocol_version: PROTOCOL_VERSION,
   199 |             operation,
   200 |             locator,
   201 |             expected_generation,
   202 |             request_nonce: RequestNonce::random()?,
   203 |             body_hash: body_hash(&body),
   204 |             authority_set_hash: authority_set_hash(authorities.as_deref()),
   205 |             requested_expiry,
```

### `crates/fubix-client/src/session.rs:221`

```text
   217 |         &self,
   218 |         operation: Operation,
   219 |         locator: Locator,
   220 |         mut targets: Vec<Locator>,
   221 |         expected_generation: u64,
   222 |         signer: &SigningKey,
   223 |         grant: GrantId,
   224 |     ) -> Result<Accepted> {
   225 |         targets.sort_unstable();
```

### `crates/fubix-client/src/session.rs:247`

```text
   243 |             last = Some(
   244 |                 self.purge_chunk(
   245 |                     operation,
   246 |                     locator,
   247 |                     expected_generation,
   248 |                     manifest,
   249 |                     batch_index,
   250 |                     false,
   251 |                     chunk.to_vec(),
```

### `crates/fubix-client/src/session.rs:265`

```text
   261 |         }
   262 |         self.purge_chunk(
   263 |             operation,
   264 |             locator,
   265 |             expected_generation,
   266 |             manifest,
   267 |             batch_count,
   268 |             true,
   269 |             Vec::new(),
```

### `crates/fubix-client/src/session.rs:281`

```text
   277 |     async fn purge_chunk(
   278 |         &self,
   279 |         operation: Operation,
   280 |         locator: Locator,
   281 |         expected_generation: u64,
   282 |         manifest: PurgeManifest,
   283 |         batch_index: u32,
   284 |         finalize: bool,
   285 |         targets: Vec<Locator>,
```

### `crates/fubix-client/src/session.rs:293`

```text
   289 |         let context = RequestContext {
   290 |             protocol_version: PROTOCOL_VERSION,
   291 |             operation,
   292 |             locator,
   293 |             expected_generation,
   294 |             request_nonce: RequestNonce::random()?,
   295 |             body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
   296 |             authority_set_hash: authority_set_hash(None),
   297 |             requested_expiry: Timestamp::EPOCH,
```

### `crates/fubix-client/src/session.rs:316`

```text
   312 | 
   313 | /// What the service granted.
   314 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   315 | pub struct Accepted {
   316 |     /// The generation now current.
   317 |     pub generation: u64,
   318 |     /// The expiry the service granted, after clamping to the immutable boundary.
   319 |     pub expiry: Timestamp,
   320 |     /// The immutable boundary established at creation.
```

### `crates/fubix-client/src/session.rs:326`

```text
   322 | }
   323 | 
   324 | fn accepted(response: ResponseKind) -> Result<Accepted> {
   325 |     match response {
   326 |         ResponseKind::Accepted { generation, expiry, absolute_max_expiry } => {
   327 |             Ok(Accepted { generation, expiry, absolute_max_expiry })
   328 |         }
   329 |         ResponseKind::Unavailable => Err(ClientError::Unavailable),
   330 |         ResponseKind::Rejected(RejectionCode::Conflict) => Err(ClientError::Conflict),
```

### `crates/fubix-client/src/shelf.rs:39`

```text
    35 | use fubix_proto::crypto::{Digest, SymmetricKey, kdf};
    36 | use fubix_proto::ids::DropScope;
    37 | use fubix_proto::keys::{AuthoritySeed, RecoveryKey, RootKeys};
    38 | use fubix_proto::objects::{
    39 |     CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, Discriminator, HeadState,
    40 |     ObjectHeader, ObjectKind, SlotAddress,
    41 | };
    42 | use fubix_proto::objects::catalog::EPOCH_SECS;
    43 | use fubix_proto::padding::Profile;
```

### `crates/fubix-client/src/shelf.rs:194`

```text
   190 |             return Ok(());
   191 |         }
   192 |         self.verify_observation(head, capability.scope)?;
   193 |         let head_locator = capability.head_locator()?;
   194 |         let checkpoint = Some(Self::checkpoint(head, now));
   195 |         let descriptor = if let Some(existing) = self.entries.get(&capability.scope) {
   196 |             if existing.head_locator != head_locator
   197 |                 || existing.absolute_max_expiry != head.absolute_max_expiry
   198 |             {
```

### `crates/fubix-client/src/shelf.rs:217`

```text
   213 |                 tags: existing.tags.clone(),
   214 |                 created_at: existing.created_at,
   215 |                 expiry: head.expiry,
   216 |                 absolute_max_expiry: existing.absolute_max_expiry,
   217 |                 checkpoint,
   218 |             }
   219 |         } else {
   220 |             CatalogDescriptor {
   221 |             scope: capability.scope,
```

### `crates/fubix-client/src/shelf.rs:238`

```text
   234 |             // §6.2.31: both horizons are taken from the Head, never fabricated
   235 |             // as "now + 180 days" on import.
   236 |             expiry: head.expiry,
   237 |             absolute_max_expiry: head.absolute_max_expiry,
   238 |             checkpoint,
   239 |             }
   240 |         };
   241 |         let created_at = descriptor.created_at;
   242 |         self.entries.insert(capability.scope, descriptor);
```

### `crates/fubix-client/src/shelf.rs:247`

```text
   243 |         self.mark_dirty(capability.scope, created_at);
   244 |         Ok(())
   245 |     }
   246 | 
   247 |     /// Updates the local checkpoint after observing a Head.
   248 |     ///
   249 |     /// This is the record that makes a rollback detectable (§5.2.3): a service
   250 |     /// that later serves an older generation contradicts a value this device has
   251 |     /// already written down.
```

### `crates/fubix-client/src/shelf.rs:250`

```text
   246 | 
   247 |     /// Updates the local checkpoint after observing a Head.
   248 |     ///
   249 |     /// This is the record that makes a rollback detectable (§5.2.3): a service
   250 |     /// that later serves an older generation contradicts a value this device has
   251 |     /// already written down.
   252 |     pub fn observe(&mut self, head: &HeadState, scope: DropScope, now: Timestamp) -> Result<()> {
   253 |         self.verify_observation(head, scope)?;
   254 |         let Some(entry) = self.entries.get_mut(&scope) else { return Ok(()) };
```

### `crates/fubix-client/src/shelf.rs:264`

```text
   260 |     }
   261 | 
   262 |     /// Checks a Head against the prior trusted observation without mutating it.
   263 |     pub fn verify_observation(&self, head: &HeadState, scope: DropScope) -> Result<()> {
   264 |         let Some(previous) = self.entries.get(&scope).and_then(|entry| entry.checkpoint) else {
   265 |             return Ok(());
   266 |         };
   267 |         Self::verify_checkpoint(head, &previous)
   268 |     }
```

### `crates/fubix-client/src/shelf.rs:267`

```text
   263 |     pub fn verify_observation(&self, head: &HeadState, scope: DropScope) -> Result<()> {
   264 |         let Some(previous) = self.entries.get(&scope).and_then(|entry| entry.checkpoint) else {
   265 |             return Ok(());
   266 |         };
   267 |         Self::verify_checkpoint(head, &previous)
   268 |     }
   269 | 
   270 |     /// Checks a freshly authenticated Head against a checkpoint before any
   271 |     /// history reachable from that Head is accepted or rendered.
```

### `crates/fubix-client/src/shelf.rs:276`

```text
   272 |     pub fn verify_checkpoint(head: &HeadState, previous: &Checkpoint) -> Result<()> {
   273 |         if head.absolute_max_expiry != previous.absolute_max_expiry {
   274 |             return Err(ClientError::Tampered);
   275 |         }
   276 |         if head.generation < previous.generation {
   277 |             return Err(ClientError::Verification(format!(
   278 |                 "the service returned generation {} for a Drop this device last saw at {}",
   279 |                 head.generation, previous.generation
   280 |             )));
```

### `crates/fubix-client/src/shelf.rs:282`

```text
   278 |                 "the service returned generation {} for a Drop this device last saw at {}",
   279 |                 head.generation, previous.generation
   280 |             )));
   281 |         }
   282 |         if head.generation == previous.generation
   283 |             && (head.checkpoint_digest() != previous.head_digest
   284 |                 || head.grant_state_hash() != previous.grant_state_hash)
   285 |         {
   286 |             return Err(ClientError::Verification(
```

### `crates/fubix-client/src/shelf.rs:306`

```text
   302 |         }
   303 |         Ok(())
   304 |     }
   305 | 
   306 |     fn checkpoint(head: &HeadState, now: Timestamp) -> Checkpoint {
   307 |         Checkpoint {
   308 |             generation: head.generation,
   309 |             head_digest: head.checkpoint_digest(),
   310 |             grant_state_hash: head.grant_state_hash(),
```

### `crates/fubix-client/src/shelf.rs:327`

```text
   323 |             self.mark_dirty(scope, created_at);
   324 |         }
   325 |     }
   326 | 
   327 |     /// Folds a descriptor in without overwriting a newer local checkpoint.
   328 |     ///
   329 |     /// Used when merging a recovered Shelf into a live one: the recovered copy
   330 |     /// may be older than what this device has already seen, and a checkpoint that
   331 |     /// moved backwards would disarm the rollback check that depends on it.
```

## Immutable children and anchors

### `crates/fubix-cli/src/main.rs:145`

```text
   141 |     Rotate {
   142 |         /// A fubix link carrying rotate authority.
   143 |         link: String,
   144 |     },
   145 |     /// Change how long a Drop lives, within its immutable maximum.
   146 |     Expiry {
   147 |         /// A fubix link carrying expiry authority.
   148 |         link: String,
   149 |         /// The new lifetime from now, such as `7d`.
```

### `crates/fubix-cli/src/main.rs:316`

```text
   312 | #[derive(Debug, Clone, Copy, ValueEnum)]
   313 | enum GrantRights {
   314 |     /// Decrypt only.
   315 |     Read,
   316 |     /// Decrypt, append, edit, merge, and hide.
   317 |     Edit,
   318 | }
   319 | 
   320 | impl From<GrantRights> for Rights {
```

### `crates/fubix-cli/src/render.rs:282`

```text
   278 |         let capability =
   279 |             Capability::owner(Version::CURRENT, secrets.scope, secrets.root, secrets.authority);
   280 |         let text = share(&capability, "https://drop.example", Style::plain());
   281 |         assert!(text.contains("control link"));
   282 |         assert!(text.contains("read+append+edit"));
   283 |         assert!(text.contains("cannot be recalled"));
   284 |         assert!(text.contains("in the link"));
   285 | 
   286 |         let reader = capability.to_read_only(0).unwrap();
```

### `crates/fubix-client/src/drop.rs:12`

```text
     8 | //!   ├─ visibility_tip    hash of the newest visibility event
     9 | //!   ├─ key_epoch         which content key seals everything at this epoch
    10 | //!   └─ grants[]          the authority set, mirrored to the service
    11 | //!
    12 | //! Revision    immutable, addressed by its own hash, parents named by hash
    13 | //! Visibility  immutable, append-only chain, addressed by its own hash
    14 | //! ```
    15 | //!
    16 | //! Addressing immutable objects *by hash* is what makes the graph walkable with
```

### `crates/fubix-client/src/drop.rs:33`

```text
    29 | //! the chain alone is sufficient.
    30 | //!
    31 | //! # Lifetime of the parts
    32 | //!
    33 | //! Revisions and visibility events are created with the Drop's *immutable
    34 | //! maximum* expiry, not its current one, so that extending a Drop's life can
    35 | //! never leave its own history expired underneath it. The Head is what expires on
    36 | //! schedule, and without the Head no revision address is derivable. To remove
    37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
```

### `crates/fubix-client/src/drop.rs:419`

```text
   415 |         }
   416 |         depth
   417 |     }
   418 | 
   419 |     /// Appends a revision carrying `document` and selects it as the new Head.
   420 |     pub async fn edit(&mut self, document: &Document) -> Result<Digest> {
   421 |         self.capability.require(Rights::EDIT)?;
   422 |         document.validate()?;
   423 | 
```

### `crates/fubix-client/src/drop.rs:439`

```text
   435 |             }
   436 |             _ => (PayloadKind::Snapshot, document.to_canonical()),
   437 |         };
   438 | 
   439 |         self.append(parents, kind, payload).await
   440 |     }
   441 | 
   442 |     /// Appends a revision without selecting it, for an `APPEND`-only holder.
   443 |     pub async fn append_only(&mut self, document: &Document) -> Result<Digest> {
```

### `crates/fubix-client/src/drop.rs:442`

```text
   438 | 
   439 |         self.append(parents, kind, payload).await
   440 |     }
   441 | 
   442 |     /// Appends a revision without selecting it, for an `APPEND`-only holder.
   443 |     pub async fn append_only(&mut self, document: &Document) -> Result<Digest> {
   444 |         self.capability.require(Rights::APPEND)?;
   445 |         document.validate()?;
   446 |         let parents = self.head.heads.clone();
```

### `crates/fubix-client/src/drop.rs:468`

```text
   464 |         }
   465 |         length
   466 |     }
   467 | 
   468 |     async fn append(
   469 |         &mut self,
   470 |         parents: Vec<Digest>,
   471 |         kind: PayloadKind,
   472 |         payload: Vec<u8>,
```

### `crates/fubix-client/src/drop.rs:479`

```text
   475 |         let next = self.head.advance(|state| state.heads = vec![hash]);
   476 |         match self.commit(Operation::HeadEdit, next).await {
   477 |             Ok(_) => {}
   478 |             Err(ClientError::Conflict) => {
   479 |                 // The immutable revision already exists. Preserve that exact
   480 |                 // hash while repeatedly reconciling with the current Head; a
   481 |                 // fresh edit would orphan the losing ciphertext.
   482 |                 let orphan = self
   483 |                     .revisions
```

### `crates/fubix-client/src/drop.rs:579`

```text
   575 |     /// Cosmetic, and the interface must say so: the ciphertext remains, and
   576 |     /// anyone holding the key and a client that ignores the flag still reads it.
   577 |     /// [`Drop::purge`] is the operation that removes ciphertext.
   578 |     pub async fn hide(&mut self, target: Digest, audience: Audience) -> Result<Digest> {
   579 |         self.append_visibility(target, true, audience).await
   580 |     }
   581 | 
   582 |     /// Restores a previously hidden revision.
   583 |     pub async fn restore(&mut self, target: Digest) -> Result<Digest> {
```

### `crates/fubix-client/src/drop.rs:587`

```text
   583 |     pub async fn restore(&mut self, target: Digest) -> Result<Digest> {
   584 |         self.append_visibility(target, false, Audience::Everyone).await
   585 |     }
   586 | 
   587 |     async fn append_visibility(
   588 |         &mut self,
   589 |         target: Digest,
   590 |         hidden: bool,
   591 |         audience: Audience,
```

### `crates/fubix-client/src/drop.rs:671`

```text
   667 |         self.commit(Operation::HeadRotate, next).await?;
   668 |         Ok(epoch)
   669 |     }
   670 | 
   671 |     /// Changes the expiry, within the immutable maximum.
   672 |     pub async fn set_expiry(&mut self, expiry: Timestamp) -> Result<Timestamp> {
   673 |         self.capability.require(Rights::EXPIRY)?;
   674 |         let clamped = expiry.min(self.head.absolute_max_expiry);
   675 |         let next = self.head.advance(|state| state.expiry = clamped);
```

### `crates/fubix-client/src/local.rs:57`

```text
    53 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    54 | pub enum Phase {
    55 |     /// The intent is recorded; nothing has been written to the service.
    56 |     Intended = 1,
    57 |     /// Immutable objects — revisions, events — have been written.
    58 |     ObjectsWritten = 2,
    59 |     /// The Head has been written, so the Drop exists and is reachable.
    60 |     HeadWritten = 3,
    61 |     /// The Shelf has recorded it. The operation is finished.
```

### `crates/fubix-client/src/session.rs:138`

```text
   134 |         kind: ObjectKind,
   135 |         locator: Locator,
   136 |         payload: SealedObject,
   137 |         authorities: Vec<ServerAuthority>,
   138 |         control_anchor: Option<Locator>,
   139 |         signer: &SigningKey,
   140 |         grant: GrantId,
   141 |         requested_expiry: Timestamp,
   142 |     ) -> Result<Accepted> {
```

### `crates/fubix-client/src/session.rs:155`

```text
   151 |             authority_set_hash: authority_set_hash(Some(&authorities)),
   152 |             requested_expiry,
   153 |             grant_id: grant,
   154 |             key_epoch: payload.header.key_epoch,
   155 |             control_anchor,
   156 |         };
   157 |         let request = CreateRequest {
   158 |             request: context.sign(signer),
   159 |             kind,
```

### `crates/fubix-client/src/session.rs:163`

```text
   159 |             kind,
   160 |             payload,
   161 |             authorities,
   162 |             admission: Admission::None,
   163 |             control_anchor,
   164 |         };
   165 | 
   166 |         let response = call(self.transport.as_ref(), endpoint::CREATE, &request).await?;
   167 |         let response = match response {
```

### `crates/fubix-client/src/session.rs:208`

```text
   204 |             authority_set_hash: authority_set_hash(authorities.as_deref()),
   205 |             requested_expiry,
   206 |             grant_id: grant,
   207 |             key_epoch: payload.header.key_epoch,
   208 |             control_anchor: None,
   209 |         };
   210 |         let request =
   211 |             CasRequest { request: context.sign(signer), payload, authorities };
   212 |         accepted(call(self.transport.as_ref(), endpoint::CAS, &request).await?)
```

### `crates/fubix-client/src/session.rs:300`

```text
   296 |             authority_set_hash: authority_set_hash(None),
   297 |             requested_expiry: Timestamp::EPOCH,
   298 |             grant_id: grant,
   299 |             key_epoch: 0,
   300 |             control_anchor: None,
   301 |         };
   302 |         let request = PurgeRequest {
   303 |             request: context.sign(signer),
   304 |             targets,
```

### `crates/fubix-client/src/session.rs:318`

```text
   314 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   315 | pub struct Accepted {
   316 |     /// The generation now current.
   317 |     pub generation: u64,
   318 |     /// The expiry the service granted, after clamping to the immutable boundary.
   319 |     pub expiry: Timestamp,
   320 |     /// The immutable boundary established at creation.
   321 |     pub absolute_max_expiry: Timestamp,
   322 | }
```

### `crates/fubix-client/src/status.rs:165`

```text
   161 |     /// The exact rights.
   162 |     pub rights: Rights,
   163 |     /// The Drop's current expiry.
   164 |     pub expiry: Timestamp,
   165 |     /// The immutable boundary established at creation.
   166 |     pub absolute_max_expiry: Timestamp,
   167 | }
   168 | 
   169 | /// The complete security state of one open Drop.
```

### `crates/fubix-client/tests/protocol.rs:280`

```text
   276 |         .unwrap();
   277 | 
   278 |     // Both hold generation 2. Alice writes first.
   279 |     let alice_hash = alice.edit(&document("alice")).await.unwrap();
   280 |     // Bob's original immutable revision loses the first CAS, then the client
   281 |     // publishes that exact hash as a concurrent branch rather than creating a
   282 |     // replacement edit.
   283 |     let bob_hash = bob.edit(&document("bob")).await.unwrap();
   284 | 
```

### `crates/fubix-client/tests/protocol.rs:313`

```text
   309 |         Drop::create(&harness.session, secrets, persona, &document("base"), DropOptions::default())
   310 |             .await
   311 |             .unwrap();
   312 | 
   313 |     // Two branches from the same parent, forced by appending without selecting
   314 |     // and then constructing a two-head state.
   315 |     let base = drop.head().heads[0];
   316 |     drop.edit(&document("left")).await.unwrap();
   317 |     let left = drop.head().heads[0];
```

### `crates/fubix-client/tests/protocol.rs:325`

```text
   321 |             Drop::open(&harness.session, drop.capability().clone(), PersonaKeys::generate().unwrap())
   322 |                 .await
   323 |                 .unwrap();
   324 |         assert_eq!(sibling.head().heads, vec![left]);
   325 |         sibling.append_only(&document("right")).await.unwrap()
   326 |     };
   327 |     assert_ne!(left, right);
   328 |     assert_ne!(base, right);
   329 | 
```

### `crates/fubix-client/tests/protocol.rs:350`

```text
   346 |     assert!(merged.files.iter().any(|file| file.content == b"left"));
   347 |     assert!(merged.files.iter().any(|file| file.content == b"right"));
   348 | }
   349 | 
   350 | /// §13.4: hiding appends, never rewrites, and is reversible.
   351 | #[tokio::test]
   352 | async fn hiding_is_append_only_and_reversible() {
   353 |     let harness = harness();
   354 |     let (_, secrets, persona) = owner_identity();
```

### `crates/fubix-client/tests/protocol.rs:679`

```text
   675 |     reader.refresh().await.unwrap();
   676 |     assert_eq!(reader.history().len(), 2);
   677 | }
   678 | 
   679 | /// §17: expiry moves within the immutable boundary and never past it.
   680 | #[tokio::test]
   681 | async fn expiry_moves_only_within_the_immutable_boundary() {
   682 |     let harness = harness();
   683 |     let (_, secrets, persona) = owner_identity();
```

### `crates/fubix-client/tests/protocol.rs:681`

```text
   677 | }
   678 | 
   679 | /// §17: expiry moves within the immutable boundary and never past it.
   680 | #[tokio::test]
   681 | async fn expiry_moves_only_within_the_immutable_boundary() {
   682 |     let harness = harness();
   683 |     let (_, secrets, persona) = owner_identity();
   684 |     let mut drop =
   685 |         Drop::create(&harness.session, secrets, persona, &document("one"), DropOptions::default())
```

### `crates/fubix-client/tests/protocol.rs:748`

```text
   744 |             .await
   745 |             .unwrap();
   746 | 
   747 |     for index in 0..257 {
   748 |         drop.append_only(&document(&format!("branch {index}"))).await.unwrap();
   749 |     }
   750 |     let targets = drop.reachable_locators().unwrap();
   751 |     assert!(targets.len() > fubix_proto::wire::MAX_PURGE_TARGETS);
   752 | 
```

### `crates/fubix-proto/src/capability.rs:56`

```text
    52 | use crate::labels;
    53 | use crate::rights::Rights;
    54 | use crate::suite::Version;
    55 | 
    56 | /// Bytes of checksum appended to an encoded capability.
    57 | const CHECKSUM_LEN: usize = 4;
    58 | 
    59 | /// Route prefix of a capability link fragment.
    60 | pub const FRAGMENT_PREFIX: &str = "v3/";
```

### `crates/fubix-proto/src/capability.rs:197`

```text
   193 | #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
   194 | pub enum Tier {
   195 |     /// Decrypt only.
   196 |     Read,
   197 |     /// Decrypt, and append or select revisions.
   198 |     Edit,
   199 |     /// Management authority over grants, rotation, expiry, visibility, and purge.
   200 |     Control,
   201 | }
```

### `crates/fubix-proto/src/capability.rs:340`

```text
   336 | 
   337 |     /// Encodes the capability as a full link against `origin`.
   338 |     ///
   339 |     /// §10.2: the locator never appears in the path. The initial request fetches
   340 |     /// one generic immutable shell; everything that identifies the object is
   341 |     /// parsed locally from the fragment.
   342 |     pub fn to_link(&self, origin: &str) -> String {
   343 |         format!("{}/#{}", origin.trim_end_matches('/'), self.to_fragment())
   344 |     }
```

### `crates/fubix-proto/src/codec.rs:141`

```text
   137 | // ---------------------------------------------------------------------------
   138 | 
   139 | /// A canonical encoder writing into an owned buffer.
   140 | ///
   141 | /// Encoding is infallible: every operation appends a canonical representation of
   142 | /// its argument. Structural discipline (writing exactly the declared number of
   143 | /// map entries, in ascending key order) is enforced by [`MapWriter`] and
   144 | /// [`ArrayWriter`] in debug builds.
   145 | #[derive(Debug, Default, Clone)]
```

### `crates/fubix-proto/src/codec.rs:653`

```text
   649 | // ---------------------------------------------------------------------------
   650 | 
   651 | /// An object with a canonical byte representation.
   652 | pub trait Encode {
   653 |     /// Appends the canonical encoding of `self` to `writer`.
   654 |     fn encode(&self, writer: &mut Writer);
   655 | 
   656 |     /// Returns the canonical encoding of `self`.
   657 |     fn to_canonical(&self) -> Vec<u8> {
```

### `crates/fubix-proto/src/labels.rs:120`

```text
   116 | /// Hash of the encrypted Grant-state Head cell.
   117 | pub const HEAD_GRANTS: &[u8] = b"fubix/head-grants-v3";
   118 | /// Hash of the witness logical Head cell.
   119 | pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v3";
   120 | /// Hash of immutable Head policy and lifetime fields.
   121 | pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v3";
   122 | 
   123 | /// Merkle leaf prefix for the consistency witness (RFC 9162 §2.1.1).
   124 | pub const WITNESS_LEAF: &[u8] = b"fubix/witness-leaf-v3";
```

### `crates/fubix-proto/src/labels.rs:121`

```text
   117 | pub const HEAD_GRANTS: &[u8] = b"fubix/head-grants-v3";
   118 | /// Hash of the witness logical Head cell.
   119 | pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v3";
   120 | /// Hash of immutable Head policy and lifetime fields.
   121 | pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v3";
   122 | 
   123 | /// Merkle leaf prefix for the consistency witness (RFC 9162 §2.1.1).
   124 | pub const WITNESS_LEAF: &[u8] = b"fubix/witness-leaf-v3";
   125 | /// Merkle interior-node prefix for the consistency witness.
```

### `crates/fubix-proto/src/labels.rs:188`

```text
   184 |             super::HEAD_SELECTION,
   185 |             super::HEAD_VISIBILITY,
   186 |             super::HEAD_GRANTS,
   187 |             super::HEAD_WITNESS,
   188 |             super::HEAD_IMMUTABLE,
   189 |             super::WITNESS_LEAF,
   190 |             super::WITNESS_NODE,
   191 |             super::WITNESS_TREE_HEAD,
   192 |             super::POW_CHALLENGE,
```

### `crates/fubix-proto/src/lib.rs:33`

```text
    29 | //! | [`codec`] | Deterministic canonical encoding, strict on decode | `R-CRYPTO-01` |
    30 | //! | [`crypto`] | Primitives, each behind a misuse-resistant interface | §8 |
    31 | //! | [`labels`] | Every domain-separation string | §8, §12, §13.1 |
    32 | //! | [`suite`] | Authenticated version and algorithm-suite identifiers | `R-CRYPTO-02/03` |
    33 | //! | [`time`] | Immutable lifetime boundaries and coarse buckets | §17, `R-LIFE-01` |
    34 | //! | [`ids`] | Non-interchangeable opaque identifiers | §16 |
    35 | //! | [`rights`] | The Grant rights bitmap | §15.4 |
    36 | //! | [`keys`] | The Recovery-Key hierarchy and per-Drop derivation | §8, §12 |
    37 | //! | [`recovery`] | Recovery-Key encoding, checksums, and passphrase wrapping | §8.1 |
```

### `crates/fubix-proto/src/lib.rs:43`

```text
    39 | //! | [`capability`] | Read / Edit / Control capabilities and link handling | §10 |
    40 | //! | [`padding`] | Length-class padding for stored objects and network frames | §20 |
    41 | //! | [`objects`] | Revisions, Heads, visibility events, Grants, catalog slots | §13, §15 |
    42 | //! | [`wire`] | Request contexts, signed mutations, uniform responses | §16 |
    43 | //! | [`witness`] | Append-only Merkle consistency witness | §13.3, RFC 9162 |
    44 | //!
    45 | //! ## Honesty
    46 | //!
    47 | //! The protocol does not claim absolute anonymity, guaranteed recipient-side
```

### `crates/fubix-proto/src/objects/catalog.rs:193`

```text
   189 |     /// this is when the Drop is expected to disappear, the boundary is the
   190 |     /// latest it *could* be made to. Showing only the boundary would tell a user
   191 |     /// their seven-day Drop has 180 days left.
   192 |     pub expiry: Timestamp,
   193 |     /// The Drop's immutable maximum expiry, so the Shelf can display a truthful
   194 |     /// availability horizon.
   195 |     ///
   196 |     /// §6.2.31 records the failure: the reviewed prototype fabricated
   197 |     /// `now + 180 days` on import, so the Shelf displayed an availability horizon
```

### `crates/fubix-proto/src/objects/catalog.rs:217`

```text
   213 |     /// Digest of the complete canonical Head observed at this generation.
   214 |     pub head_digest: Digest,
   215 |     /// The `grant_state_hash` observed at that generation.
   216 |     pub grant_state_hash: Digest,
   217 |     /// The immutable lifetime boundary observed for the Drop.
   218 |     pub absolute_max_expiry: Timestamp,
   219 |     /// When the observation was made, by the client's own clock.
   220 |     pub observed_at: Timestamp,
   221 |     /// Last verified witness tree head, pinned locally on first observation.
```

### `crates/fubix-proto/src/objects/document.rs:296`

```text
   292 | 
   293 |     /// Applies the patch to `base`.
   294 |     ///
   295 |     /// Deterministic by construction: removals first, then in-place replacement
   296 |     /// of files that already exist, then appends in the patch's canonical order.
   297 |     /// Two clients applying the same patch to the same base produce the same
   298 |     /// bytes, which is what lets the result be hashed and compared.
   299 |     pub fn apply(&self, base: &Document) -> Result<Document, DocumentError> {
   300 |         let mut files: Vec<DocumentFile> = base
```

### `crates/fubix-proto/src/objects/head.rs:27`

```text
    23 | //! checkpoint. It does **not** let a clean client with no prior state distinguish
    24 | //! the latest valid Head from an older valid Head. A malicious server can serve a
    25 | //! consistent older generation, or serve different generations to different
    26 | //! readers, and no amount of hashing inside the Head detects it. That requires a
    27 | //! local checkpoint, gossip, or an independent append-only witness — hence
    28 | //! [`WitnessCheckpoint`], and hence the honest wording in the security-state panel.
    29 | 
    30 | use crate::codec::{self, Decode, Encode, Reader, Writer};
    31 | use crate::crypto::{Digest, VerifyingKey, hash};
```

### `crates/fubix-proto/src/objects/head.rs:65`

```text
    61 |     /// Commitment to the complete Grant state.
    62 |     pub grants: Digest,
    63 |     /// Commitment to the optional witness receipt.
    64 |     pub witness: Digest,
    65 |     /// Commitment to immutable Head policy and lifetime fields.
    66 |     pub immutable: Digest,
    67 | }
    68 | 
    69 | impl Encode for HeadManifest {
```

### `crates/fubix-proto/src/objects/head.rs:77`

```text
    73 |         self.revision_selection.encode(map.key(2));
    74 |         self.visibility.encode(map.key(3));
    75 |         self.grants.encode(map.key(4));
    76 |         self.witness.encode(map.key(5));
    77 |         self.immutable.encode(map.key(6));
    78 |         map.finish();
    79 |     }
    80 | }
    81 | 
```

### `crates/fubix-proto/src/objects/head.rs:90`

```text
    86 |         let revision_selection = Digest::decode(map.key(2)?)?;
    87 |         let visibility = Digest::decode(map.key(3)?)?;
    88 |         let grants = Digest::decode(map.key(4)?)?;
    89 |         let witness = Digest::decode(map.key(5)?)?;
    90 |         let immutable = Digest::decode(map.key(6)?)?;
    91 |         map.end()?;
    92 |         Ok(Self { generation, revision_selection, visibility, grants, witness, immutable })
    93 |     }
    94 | }
```

## Expiry propagation

### `crates/fubix-cli/src/app.rs:206`

```text
   202 | /// Turns a client error into something a person can act on.
   203 | pub(crate) fn explain(error: &ClientError) -> String {
   204 |     match error {
   205 |         ClientError::Unavailable => {
   206 |             "That Drop is not available. It may never have existed, it may have expired, it may \
   207 |              have been removed, or this link may not carry the authority for it — the service \
   208 |              does not distinguish these, and neither can this client."
   209 |                 .to_owned()
   210 |         }
```

### `crates/fubix-cli/src/main.rs:42`

```text
    38 | use fubix_proto::objects::{AttributionMode, Audience, Document, DocumentFile, MediaKind};
    39 | use fubix_proto::recovery;
    40 | use fubix_proto::rights::Rights;
    41 | use fubix_proto::sigil::Sigil;
    42 | use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    43 | 
    44 | use app::{Context, Options};
    45 | use error::{CliError, Result};
    46 | 
```

### `crates/fubix-cli/src/main.rs:146`

```text
   142 |         /// A fubix link carrying rotate authority.
   143 |         link: String,
   144 |     },
   145 |     /// Change how long a Drop lives, within its immutable maximum.
   146 |     Expiry {
   147 |         /// A fubix link carrying expiry authority.
   148 |         link: String,
   149 |         /// The new lifetime from now, such as `7d`.
   150 |         ttl: String,
```

### `crates/fubix-cli/src/main.rs:374`

```text
   370 |             visibility(&context, &link, &revision, false, Audience::Everyone).await
   371 |         }
   372 |         Command::Merge { link } => merge(&context, &link).await,
   373 |         Command::Rotate { link } => rotate(&context, &link).await,
   374 |         Command::Expiry { link, ttl } => expiry(&context, &link, &ttl).await,
   375 |         Command::Purge { link, yes } => purge(&context, &link, yes).await,
   376 |         Command::Remove { link, yes } => remove(&context, &link, yes).await,
   377 |         Command::Share { link, tier } => share(&context, &link, tier).await,
   378 |         Command::Status { link } => status(&context, &link).await,
```

### `crates/fubix-cli/src/main.rs:550`

```text
   546 |     println!();
   547 |     println!(
   548 |         "{}",
   549 |         context.style.dim(&format!(
   550 |             "expires in {} at the latest; the 180-day maximum was fixed when it was created",
   551 |             render::humanize(drop.head().expiry.saturating_since(context.now()))
   552 |         ))
   553 |     );
   554 |     Ok(())
```

### `crates/fubix-cli/src/main.rs:669`

```text
   665 |     );
   666 |     Ok(())
   667 | }
   668 | 
   669 | async fn expiry(context: &Context, link: &str, ttl: &str) -> Result<()> {
   670 |     let mut drop = open_drop(context, link).await?;
   671 |     let requested = context.now().saturating_add(parse_ttl(ttl)?);
   672 |     let granted = drop.set_expiry(requested).await?;
   673 |     println!("Expires in {}.", render::humanize(granted.saturating_since(context.now())));
```

### `crates/fubix-cli/src/main.rs:673`

```text
   669 | async fn expiry(context: &Context, link: &str, ttl: &str) -> Result<()> {
   670 |     let mut drop = open_drop(context, link).await?;
   671 |     let requested = context.now().saturating_add(parse_ttl(ttl)?);
   672 |     let granted = drop.set_expiry(requested).await?;
   673 |     println!("Expires in {}.", render::humanize(granted.saturating_since(context.now())));
   674 |     if granted < requested {
   675 |         println!(
   676 |             "{}",
   677 |             context.style.dim(
```

### `crates/fubix-cli/src/main.rs:1089`

```text
  1085 |     if seconds == 0 {
  1086 |         return Err(CliError::Usage("a lifetime of zero is not a lifetime".into()));
  1087 |     }
  1088 |     let duration = Duration::from_secs(seconds);
  1089 |     if duration.exceeds_max_lifetime() {
  1090 |         return Err(CliError::Usage(format!(
  1091 |             "the protocol maximum is {}; a Drop cannot live longer whatever is asked for",
  1092 |             render::humanize(MAX_LIFETIME)
  1093 |         )));
```

### `crates/fubix-cli/src/main.rs:1111`

```text
  1107 | 
  1108 |     #[test]
  1109 |     fn lifetimes_are_bounded_by_the_protocol_maximum() {
  1110 |         assert_eq!(parse_ttl("7d").unwrap(), Duration::from_days(7));
  1111 |         assert_eq!(parse_ttl("180d").unwrap(), MAX_LIFETIME);
  1112 |         assert!(parse_ttl("181d").is_err());
  1113 |         assert!(parse_ttl("0s").is_err());
  1114 |         assert!(parse_ttl("soon").is_err());
  1115 |     }
```

### `crates/fubix-client/src/drop.rs:34`

```text
    30 | //!
    31 | //! # Lifetime of the parts
    32 | //!
    33 | //! Revisions and visibility events are created with the Drop's *immutable
    34 | //! maximum* expiry, not its current one, so that extending a Drop's life can
    35 | //! never leave its own history expired underneath it. The Head is what expires on
    36 | //! schedule, and without the Head no revision address is derivable. To remove
    37 | //! ciphertext before that boundary, use [`Drop::delete`] or [`Drop::purge`],
    38 | //! which name every reachable object explicitly.
```

### `crates/fubix-client/src/drop.rs:56`

```text
    52 | use fubix_proto::padding::Profile;
    53 | use fubix_proto::rights::Rights;
    54 | use fubix_proto::sigil::Sigil;
    55 | use fubix_proto::suite::Version;
    56 | use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    57 | use fubix_proto::wire::{Operation, ServerAuthority, StoredObject};
    58 | 
    59 | use crate::error::{ClientError, Result};
    60 | use crate::session::Session;
```

### `crates/fubix-client/src/drop.rs:152`

```text
   148 |     /// Creates a new Drop holding `document`.
   149 |     ///
   150 |     /// Two objects are written, in this order: the initial revision, then the
   151 |     /// Head that selects it. If the second write fails the first is an orphan —
   152 |     /// unreachable, and reclaimed at its expiry — which is why the operation
   153 |     /// returns the capability only once both have landed, and why a Shelf records
   154 |     /// the intent in its journal before starting (§6.2.29).
   155 |     pub async fn create(
   156 |         session: &'a Session,
```

### `crates/fubix-client/src/drop.rs:165`

```text
   161 |     ) -> Result<Self> {
   162 |         document.validate()?;
   163 |         let now = session.now();
   164 |         let lifetime = Lifetime::new(now);
   165 |         let expiry = now
   166 |             .saturating_add(options.lifetime.min(MAX_LIFETIME))
   167 |             .min(lifetime.absolute_max_expiry());
   168 | 
   169 |         let capability = Capability::owner(
```

### `crates/fubix-client/src/drop.rs:179`

```text
   175 |         let locator_key = secrets.root.locator_key();
   176 |         let epoch_key = secrets.root.epoch_key(0);
   177 | 
   178 |         let root_grant =
   179 |             GrantRecord::root(secrets.authority.public(), lifetime.absolute_max_expiry());
   180 |         let authorities = vec![authority_from(&root_grant)];
   181 | 
   182 |         // The initial revision: a snapshot, no parents.
   183 |         let revision = build_revision(
```

### `crates/fubix-client/src/drop.rs:205`

```text
   201 |             options.padding,
   202 |             &authorities,
   203 |             &secrets.authority,
   204 |             ROOT_GRANT_ID,
   205 |             lifetime.absolute_max_expiry(),
   206 |         )
   207 |         .await?;
   208 | 
   209 |         // The Head, selecting it.
```

### `crates/fubix-client/src/drop.rs:213`

```text
   209 |         // The Head, selecting it.
   210 |         let mut head = HeadState::initial(
   211 |             options.version,
   212 |             lifetime,
   213 |             expiry,
   214 |             options.attribution,
   215 |             options.padding,
   216 |             root_grant,
   217 |         );
```

### `crates/fubix-client/src/drop.rs:232`

```text
   228 |                 authorities,
   229 |                 None,
   230 |                 &secrets.authority.signing_key(),
   231 |                 ROOT_GRANT_ID,
   232 |                 expiry,
   233 |             )
   234 |             .await?;
   235 | 
   236 |         Ok(Self {
```

### `crates/fubix-client/src/drop.rs:274`

```text
   270 |         let options = DropOptions {
   271 |             version: head.version,
   272 |             attribution: head.attribution,
   273 |             padding: head.padding,
   274 |             lifetime: head.expiry.saturating_since(session.now()),
   275 |             checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   276 |         };
   277 |         let mut drop = Self {
   278 |             session,
```

### `crates/fubix-client/src/drop.rs:295`

```text
   291 | 
   292 |     /// Re-reads the Head and the history.
   293 |     pub async fn refresh(&mut self) -> Result<()> {
   294 |         let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
   295 |         if head.absolute_max_expiry != self.head.absolute_max_expiry
   296 |             || head.generation < self.head.generation
   297 |             || (head.generation == self.head.generation
   298 |                 && head.checkpoint_digest() != self.head.checkpoint_digest())
   299 |         {
```

### `crates/fubix-client/src/drop.rs:538`

```text
   534 |             self.head.padding,
   535 |             &self.authorities(),
   536 |             self.authority_seed()?,
   537 |             self.grant_id(),
   538 |             self.head.absolute_max_expiry,
   539 |         )
   540 |         .await?;
   541 |         self.revisions.insert(hash, revision);
   542 |         Ok(hash)
```

### `crates/fubix-client/src/drop.rs:640`

```text
   636 |                 self.authorities(),
   637 |                 Some(self.locator()?),
   638 |                 &self.authority_seed()?.signing_key(),
   639 |                 self.grant_id(),
   640 |                 self.head.absolute_max_expiry,
   641 |             )
   642 |             .await?;
   643 | 
   644 |         let next = self.head.advance(|state| state.visibility_tip = Some(hash));
```

### `crates/fubix-client/src/drop.rs:671`

```text
   667 |         self.commit(Operation::HeadRotate, next).await?;
   668 |         Ok(epoch)
   669 |     }
   670 | 
   671 |     /// Changes the expiry, within the immutable maximum.
   672 |     pub async fn set_expiry(&mut self, expiry: Timestamp) -> Result<Timestamp> {
   673 |         self.capability.require(Rights::EXPIRY)?;
   674 |         let clamped = expiry.min(self.head.absolute_max_expiry);
   675 |         let next = self.head.advance(|state| state.expiry = clamped);
```

### `crates/fubix-client/src/drop.rs:673`

```text
   669 |     }
   670 | 
   671 |     /// Changes the expiry, within the immutable maximum.
   672 |     pub async fn set_expiry(&mut self, expiry: Timestamp) -> Result<Timestamp> {
   673 |         self.capability.require(Rights::EXPIRY)?;
   674 |         let clamped = expiry.min(self.head.absolute_max_expiry);
   675 |         let next = self.head.advance(|state| state.expiry = clamped);
   676 |         let accepted = self.commit(Operation::HeadExpiry, next).await?;
   677 |         Ok(accepted)
```

### `crates/fubix-client/src/drop.rs:699`

```text
   695 |             epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
   696 |         }
   697 |         // §17: a Grant may never outlive the Drop it grants access to.
   698 |         let terms = crate::grants::OfferTerms {
   699 |             valid_until: terms.valid_until.min(self.head.expiry),
   700 |             ..terms.clone()
   701 |         };
   702 |         crate::grants::make_offer(
   703 |             self.head.version,
```

### `crates/fubix-client/src/drop.rs:742`

```text
   738 |         for epoch in &terms.epochs {
   739 |             epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
   740 |         }
   741 |         let terms = crate::grants::OfferTerms {
   742 |             valid_until: terms.valid_until.min(parent_record.valid_until).min(self.head.expiry),
   743 |             ..terms.clone()
   744 |         };
   745 |         crate::grants::make_suboffer(
   746 |             self.head.version,
```

### `crates/fubix-client/src/drop.rs:871`

```text
   867 |     }
   868 | 
   869 |     /// Deletes the Drop and every reachable object from active service.
   870 |     ///
   871 |     /// A tombstone keeps the locator unusable until the original 180-day boundary
   872 |     /// (§17), so an old capability cannot recreate the Drop under a fresh
   873 |     /// lifetime. Nothing here reaches copies a reader already holds.
   874 |     pub async fn delete(&mut self) -> Result<()> {
   875 |         self.capability.require(Rights::DELETE)?;
```

### `crates/fubix-client/src/drop.rs:897`

```text
   893 |         let locator = self.locator()?;
   894 |         let change = match operation {
   895 |             Operation::HeadEdit | Operation::HeadMerge => HeadChange::Selection,
   896 |             Operation::HeadVisibility => HeadChange::Visibility,
   897 |             Operation::HeadExpiry => HeadChange::Expiry,
   898 |             Operation::HeadRotate => HeadChange::Epoch,
   899 |             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
   900 |             Operation::HeadWitness => HeadChange::Witness,
   901 |             _ => return Err(ClientError::Verification("operation is not a Head transition".into())),
```

### `crates/fubix-client/src/drop.rs:930`

```text
   926 |                 sealed,
   927 |                 authorities,
   928 |                 &self.authority_seed()?.signing_key(),
   929 |                 self.grant_id(),
   930 |                 next.expiry,
   931 |             )
   932 |             .await?;
   933 | 
   934 |         self.head = next;
```

### `crates/fubix-client/src/drop.rs:938`

```text
   934 |         self.head = next;
   935 |         self.head.generation = accepted.generation;
   936 |         self.head.expiry = accepted.expiry;
   937 |         self.head_sealed = accepted_sealed;
   938 |         Ok(accepted.expiry)
   939 |     }
   940 | 
   941 |     async fn load_history(&mut self) -> Result<()> {
   942 |         let locator_key = self.locator_key()?;
```

### `crates/fubix-client/src/drop.rs:1109`

```text
  1105 |     padding: Profile,
  1106 |     authorities: &[ServerAuthority],
  1107 |     seed: &fubix_proto::keys::AuthoritySeed,
  1108 |     grant: GrantId,
  1109 |     expiry: Timestamp,
  1110 | ) -> Result<Locator> {
  1111 |     let hash = revision.hash();
  1112 |     let locator = locator_key.revision(hash);
  1113 |     let sealed = fubix_proto::objects::seal(
```

### `crates/fubix-client/src/drop.rs:1135`

```text
  1131 |             authorities.to_vec(),
  1132 |             Some(locator_key.head()),
  1133 |             &seed.signing_key(),
  1134 |             grant,
  1135 |             expiry,
  1136 |         )
  1137 |         .await?;
  1138 |     Ok(locator)
  1139 | }
```

### `crates/fubix-client/src/drop.rs:1151`

```text
  1147 |     // The service reports the generation it holds; the Head reports the
  1148 |     // generation it was sealed at. A mismatch means one of them is lying, and
  1149 |     // the client refuses rather than picking a winner.
  1150 |     if head.generation != stored.generation
  1151 |         || head.absolute_max_expiry != stored.absolute_max_expiry
  1152 |         || stored.kind != ObjectKind::Head
  1153 |         || stored.payload.header.kind != ObjectKind::Head
  1154 |         || stored.payload.header.discriminator != Discriminator::from_generation(stored.generation)
  1155 |         || stored.payload.header.key_epoch != head.key_epoch
```

### `crates/fubix-client/src/drop.rs:1164`

```text
  1160 |         .grants
  1161 |         .iter()
  1162 |         .map(|record| {
  1163 |             let mut authority = authority_from(record);
  1164 |             authority.valid_until = authority.valid_until.min(head.expiry);
  1165 |             authority
  1166 |         })
  1167 |         .collect();
  1168 |     if stored.authorities != expected_authorities {
```

### `crates/fubix-client/src/error.rs:5`

```text
     1 | //! Client errors.
     2 | //!
     3 | //! The error type distinguishes what a user can act on from what they cannot.
     4 | //! `Unavailable` is deliberately coarse — the service will not say whether an
     5 | //! object is missing, expired, deleted, or beyond the caller's authority, and the
     6 | //! client must not invent a distinction the protocol refuses to make.
     7 | 
     8 | use fubix_proto::capability::CapabilityError;
     9 | use fubix_proto::objects::{DocumentError, GrantError, ObjectError, RevisionError};
```

### `crates/fubix-client/src/error.rs:21`

```text
    17 |     /// The service could not be reached, or answered unintelligibly.
    18 |     #[error(transparent)]
    19 |     Transport(#[from] TransportError),
    20 | 
    21 |     /// The object is missing, expired, deleted, or beyond this capability.
    22 |     ///
    23 |     /// The service does not distinguish these, so neither does this error. §16.3
    24 |     /// makes that indistinguishability a requirement, and a client that guessed
    25 |     /// would be inventing an oracle the protocol went to some trouble to remove.
```

### `crates/fubix-client/src/error.rs:26`

```text
    22 |     ///
    23 |     /// The service does not distinguish these, so neither does this error. §16.3
    24 |     /// makes that indistinguishability a requirement, and a client that guessed
    25 |     /// would be inventing an oracle the protocol went to some trouble to remove.
    26 |     #[error("that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability")]
    27 |     Unavailable,
    28 | 
    29 |     /// Another writer changed the Drop first.
    30 |     #[error("another editor changed this Drop; reload and try again")]
```

### `crates/fubix-client/src/grants.rs:62`

```text
    58 |         device_root: &SymmetricKey,
    59 |         invitation_id: InvitationId,
    60 |         suite: Suite,
    61 |         requested_rights: Rights,
    62 |         expiry: Timestamp,
    63 |         note: impl Into<String>,
    64 |     ) -> Self {
    65 |         let (hpke_private, hpke_public, authority) =
    66 |             Invitation::derive_keys(device_root, invitation_id, suite);
```

### `crates/fubix-client/src/grants.rs:73`

```text
    69 |             invitation_id,
    70 |             hpke_public,
    71 |             &authority,
    72 |             requested_rights,
    73 |             expiry,
    74 |             note,
    75 |         );
    76 |         Self { invitation, hpke_private, authority }
    77 |     }
```

### `crates/fubix-client/src/grants.rs:208`

```text
   204 |     /// Exactly what the delegate may do.
   205 |     pub rights: Rights,
   206 |     /// Not valid before.
   207 |     pub valid_from: Timestamp,
   208 |     /// Not valid at or after. Clamped to the Drop's expiry by the caller.
   209 |     pub valid_until: Timestamp,
   210 |     /// How many further levels of delegation this Grant permits.
   211 |     pub max_delegation_depth: u8,
   212 |     /// Which content epochs the delegate may read.
```

### `crates/fubix-client/src/grants.rs:645`

```text
   641 |         ));
   642 |     }
   643 | 
   644 |     #[test]
   645 |     fn an_expired_invitation_cannot_be_used() {
   646 |         let secrets = DropSecrets::generate().unwrap();
   647 |         let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
   648 |         let delegate = delegate(8, Rights::READER, Suite::Classical);
   649 |         let mut epoch_keys = BTreeMap::new();
```

### `crates/fubix-client/src/lib.rs:24`

```text
    20 | //!
    21 | //! ## What this client is careful about
    22 | //!
    23 | //! * **It never invents a distinction the protocol refuses to make.** Missing,
    24 | //!   expired, deleted, and unauthorized arrive as one answer, and
    25 | //!   [`error::ClientError::Unavailable`] says all four.
    26 | //! * **It fails closed.** Local state that does not decrypt poisons the store
    27 | //!   rather than being replaced with an empty one (§6.2.19), and an object that
    28 | //!   does not authenticate is [`error::ClientError::Tampered`], not a warning.
```

### `crates/fubix-client/src/local.rs:85`

```text
    81 |     pub const fn recovery(self) -> &'static str {
    82 |         match self {
    83 |             Self::Intended => "nothing reached the service; the operation can simply be retried",
    84 |             Self::ObjectsWritten => {
    85 |                 "some objects exist but nothing references them; they are unreachable and expire \
    86 |                  on their own"
    87 |             }
    88 |             Self::HeadWritten => {
    89 |                 "the Drop exists and its link is recorded here; it is not yet in the Shelf"
```

### `crates/fubix-client/src/session.rs:34`

```text
    30 | 
    31 | /// Where the client's notion of "now" comes from.
    32 | ///
    33 | /// Assumption `A-08`: device time is untrusted. It is used to *request* an
    34 | /// expiry and to stamp a revision the author admits to writing; the service
    35 | /// clamps the first against its own clock, and the second is labelled as
    36 | /// client-asserted wherever it is displayed.
    37 | #[derive(Debug, Clone)]
    38 | pub enum Clock {
```

### `crates/fubix-client/src/session.rs:141`

```text
   137 |         authorities: Vec<ServerAuthority>,
   138 |         control_anchor: Option<Locator>,
   139 |         signer: &SigningKey,
   140 |         grant: GrantId,
   141 |         requested_expiry: Timestamp,
   142 |     ) -> Result<Accepted> {
   143 |         let body = fubix_proto::codec::Encode::to_canonical(&payload);
   144 |         let context = RequestContext {
   145 |             protocol_version: PROTOCOL_VERSION,
```

### `crates/fubix-client/src/session.rs:152`

```text
   148 |             expected_generation: 0,
   149 |             request_nonce: RequestNonce::random()?,
   150 |             body_hash: body_hash(&body),
   151 |             authority_set_hash: authority_set_hash(Some(&authorities)),
   152 |             requested_expiry,
   153 |             grant_id: grant,
   154 |             key_epoch: payload.header.key_epoch,
   155 |             control_anchor,
   156 |         };
```

## Grant and Persona binding

### `crates/fubix-cli/src/app.rs:10`

```text
     6 | use fubix_client::shelf::Shelf;
     7 | use fubix_client::transport::{HttpConfig, HttpTransport, Transport};
     8 | use fubix_client::{ClientError, LocalStore, ShelfProfile};
     9 | use fubix_proto::capability::Capability;
    10 | use fubix_proto::keys::{PersistenceLevel, PersonaKeys, RecoveryKey, RootKeys};
    11 | use fubix_proto::ids::DropScope;
    12 | use fubix_proto::time::Timestamp;
    13 | 
    14 | use crate::error::{CliError, Result};
```

### `crates/fubix-cli/src/app.rs:87`

```text
    83 |     pub(crate) fn roots(&self) -> Result<RootKeys> {
    84 |         Ok(self.recovery_key()?.roots())
    85 |     }
    86 | 
    87 |     /// The Persona for one Drop.
    88 |     ///
    89 |     /// Derived from the root and the Drop's scope nonce (§12), so a recovered
    90 |     /// Shelf reproduces the same signing identity — and therefore the same Sigil —
    91 |     /// that collaborators already recognise. Without a Recovery Key there is no
```

### `crates/fubix-cli/src/app.rs:92`

```text
    88 |     ///
    89 |     /// Derived from the root and the Drop's scope nonce (§12), so a recovered
    90 |     /// Shelf reproduces the same signing identity — and therefore the same Sigil —
    91 |     /// that collaborators already recognise. Without a Recovery Key there is no
    92 |     /// continuity to reproduce, and a fresh Persona is generated.
    93 |     pub(crate) fn persona(&self, scope: DropScope) -> Result<PersonaKeys> {
    94 |         match &self.recovery {
    95 |             Some(recovery) => Ok(recovery.roots().persona(scope)),
    96 |             None => PersonaKeys::generate().map_err(CliError::from),
```

### `crates/fubix-cli/src/envelope.rs:20`

```text
    16 | /// Prefix for an Invitation.
    17 | pub(crate) const INVITATION: &str = "fbxinv1";
    18 | /// Prefix for a signed Grant offer.
    19 | pub(crate) const OFFER: &str = "fbxoff1";
    20 | /// Prefix for a completed, countersigned Grant.
    21 | pub(crate) const GRANT: &str = "fbxgrt1";
    22 | 
    23 | const CHECKSUM_LEN: usize = 4;
    24 | const DOMAIN: &[u8] = b"fubix/cli-envelope-v3";
```

### `crates/fubix-cli/src/envelope.rs:67`

```text
    63 |         _ => "fubix",
    64 |     }
    65 | }
    66 | 
    67 | /// A Grant offer together with the grantor's Persona and signature.
    68 | ///
    69 | /// The three travel as one token because a delegate needs all three to verify:
    70 | /// the offer says what is being granted, the Persona says who is granting it, and
    71 | /// the signature ties the two together (§15.2).
```

### `crates/fubix-cli/src/envelope.rs:76`

```text
    72 | #[derive(Debug, Clone, PartialEq, Eq)]
    73 | pub(crate) struct SignedOffer {
    74 |     /// The offer.
    75 |     pub offer: fubix_proto::objects::GrantOffer,
    76 |     /// The grantor's Persona for this Drop.
    77 |     pub grantor_persona: VerifyingKey,
    78 |     /// The grantor's signature over the canonical offer.
    79 |     pub signature: Signature,
    80 | }
```

### `crates/fubix-cli/src/envelope.rs:86`

```text
    82 | impl Encode for SignedOffer {
    83 |     fn encode(&self, writer: &mut Writer) {
    84 |         let mut map = writer.map(3);
    85 |         self.offer.encode(map.key(1));
    86 |         self.grantor_persona.encode(map.key(2));
    87 |         self.signature.encode(map.key(3));
    88 |         map.finish();
    89 |     }
    90 | }
```

### `crates/fubix-cli/src/envelope.rs:96`

```text
    92 | impl Decode for SignedOffer {
    93 |     fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
    94 |         let mut map = reader.map()?;
    95 |         let offer = fubix_proto::objects::GrantOffer::decode(map.key(1)?)?;
    96 |         let grantor_persona = VerifyingKey::decode(map.key(2)?)?;
    97 |         let signature = Signature::decode(map.key(3)?)?;
    98 |         map.end()?;
    99 |         Ok(Self { offer, grantor_persona, signature })
   100 |     }
```

### `crates/fubix-cli/src/envelope.rs:99`

```text
    95 |         let offer = fubix_proto::objects::GrantOffer::decode(map.key(1)?)?;
    96 |         let grantor_persona = VerifyingKey::decode(map.key(2)?)?;
    97 |         let signature = Signature::decode(map.key(3)?)?;
    98 |         map.end()?;
    99 |         Ok(Self { offer, grantor_persona, signature })
   100 |     }
   101 | }
   102 | 
   103 | #[cfg(test)]
```

### `crates/fubix-cli/src/envelope.rs:188`

```text
   184 |             &capabilities,
   185 |         )
   186 |         .unwrap();
   187 |         let signed = SignedOffer {
   188 |             grantor_persona: key.verifying_key(),
   189 |             signature: key.sign(fubix_proto::labels::GRANT_OFFER_SIGNATURE, &offer.to_canonical()),
   190 |             offer,
   191 |         };
   192 |         let token = encode(OFFER, &signed);
```

### `crates/fubix-cli/src/main.rs:217`

```text
   213 |         #[arg(long, default_value = "30d")]
   214 |         ttl: String,
   215 |     },
   216 |     /// Accept a Grant offer, producing a link you can use.
   217 |     Countersign {
   218 |         /// A grant-offer token.
   219 |         offer: String,
   220 |     },
   221 |     /// Revoke a Grant. Stops future writes; retracts nothing already read.
```

### `crates/fubix-cli/src/main.rs:346`

```text
   342 |     }
   343 | }
   344 | 
   345 | async fn run(cli: Cli) -> Result<()> {
   346 |     // `init`, `key combine`, and `countersign` are the only commands that make
   347 |     // sense before a service is configured, so they are handled before a context
   348 |     // is built.
   349 |     if let Command::Init { unsafe_plaintext, force } = cli.command {
   350 |         return init(&cli.options, unsafe_plaintext, force);
```

### `crates/fubix-cli/src/main.rs:385`

```text
   381 |         Command::Invite { rights, ttl, note } => invite(&context, rights.into(), &ttl, &note),
   382 |         Command::Grant { link, invitation, rights, ttl } => {
   383 |             grant(&context, &link, &invitation, rights.into(), &ttl).await
   384 |         }
   385 |         Command::Countersign { offer } => countersign(&context, &offer),
   386 |         Command::Revoke { link, grant } => revoke(&context, &link, &grant).await,
   387 |     }
   388 | }
   389 | 
```

### `crates/fubix-cli/src/main.rs:507`

```text
   503 |     let document = read_document(files, title, stdin_name).await?;
   504 |     let lifetime = parse_ttl(ttl)?;
   505 |     let secrets = fubix_proto::keys::DropSecrets::generate()?;
   506 |     let scope = secrets.scope;
   507 |     let persona = context.persona(scope)?;
   508 | 
   509 |     let options = DropOptions { attribution, lifetime, ..DropOptions::default() };
   510 | 
   511 |     // Local state is opened exactly once. The store takes an exclusive file
```

### `crates/fubix-cli/src/main.rs:527`

```text
   523 |         Some(store) => Some(store.begin("create drop", context.now())?),
   524 |         None => None,
   525 |     };
   526 | 
   527 |     let drop = Drop::create(&context.session, secrets, persona, &document, options).await?;
   528 |     let capability = drop.capability().clone();
   529 | 
   530 |     if let (Some(store), Some(entry)) = (&local, &mut entry) {
   531 |         entry.capability = Some(capability.to_fragment());
```

### `crates/fubix-cli/src/main.rs:737`

```text
   733 |             drop.capability().to_read_only(drop.head().key_epoch)?
   734 |         }
   735 |         ShareTier::Control => {
   736 |             // An editor key cannot be relabelled as control. Scoped edit access
   737 |             // is issued only through the countersigned Grant workflow.
   738 |             capability.require(Rights::CONTROLLER)?;
   739 |             capability
   740 |         }
   741 |     };
```

### `crates/fubix-cli/src/main.rs:771`

```text
   767 |         println!("{}", context.style.strong("grants"));
   768 |         for record in &drop.head().grants {
   769 |             println!(
   770 |                 "  {}  {}  {}",
   771 |                 context.style.dim(&record.grant_id.short()),
   772 |                 context.style.accent(&format!("{:<24}", record.rights.to_string())),
   773 |                 if record.revoked { context.style.warn("revoked") } else { String::new() }
   774 |             );
   775 |         }
```

### `crates/fubix-cli/src/main.rs:782`

```text
   778 | }
   779 | 
   780 | fn sigil(context: &Context, link: &str) -> Result<()> {
   781 |     let capability = app::capability(link)?;
   782 |     let persona = context.persona(capability.scope)?;
   783 |     print!("{}", render::sigil(&Sigil::from_persona(persona.public()), context.style));
   784 |     Ok(())
   785 | }
   786 | 
```

### `crates/fubix-cli/src/main.rs:913`

```text
   909 |         valid_until: context.now().saturating_add(parse_ttl(ttl)?),
   910 |         max_delegation_depth: 0,
   911 |         epochs: vec![drop.head().key_epoch],
   912 |     };
   913 |     let grant_id = GrantId::random()?;
   914 |     let (offer, signature) = drop.offer_grant(&invitation, &terms, grant_id)?;
   915 |     let signed = envelope::SignedOffer {
   916 |         offer,
   917 |         grantor_persona: drop.persona().public(),
```

### `crates/fubix-cli/src/main.rs:928`

```text
   924 |     println!();
   925 |     println!(
   926 |         "{}",
   927 |         context.style.dim(
   928 |             "It is not in force until they countersign it and you install the result with \
   929 |              `fubix countersign`'s output."
   930 |         )
   931 |     );
   932 |     Ok(())
```

### `crates/fubix-cli/src/main.rs:929`

```text
   925 |     println!(
   926 |         "{}",
   927 |         context.style.dim(
   928 |             "It is not in force until they countersign it and you install the result with \
   929 |              `fubix countersign`'s output."
   930 |         )
   931 |     );
   932 |     Ok(())
   933 | }
```

### `crates/fubix-cli/src/main.rs:947`

```text
   943 |         signed.offer.valid_until,
   944 |         "",
   945 |     );
   946 | 
   947 |     // The Persona is per-Drop, so it can only be derived once the offer's scope
   948 |     // is known (§12).
   949 |     let scope = delegate.inspect(&signed.offer)?.scope;
   950 |     let persona = context.persona(scope)?;
   951 | 
```

### `crates/fubix-cli/src/main.rs:954`

```text
   950 |     let persona = context.persona(scope)?;
   951 | 
   952 |     let (grant, capability) = delegate.countersign(
   953 |         signed.offer,
   954 |         Some(signed.grantor_persona),
   955 |         Some(signed.signature),
   956 |         Rights::CONTROLLER,
   957 |         context.now(),
   958 |         &persona,
```

### `crates/fubix-cli/src/main.rs:961`

```text
   957 |         context.now(),
   958 |         &persona,
   959 |     )?;
   960 | 
   961 |     println!("{}", context.style.strong("Countersigned"));
   962 |     println!();
   963 |     print!("{}", render::share(&capability, &context.origin, context.style));
   964 |     println!();
   965 |     println!("Send this back so the grantor can install it:");
```

### `crates/fubix-cli/src/main.rs:972`

```text
   968 |     Ok(())
   969 | }
   970 | 
   971 | async fn revoke(context: &Context, link: &str, grant: &str) -> Result<()> {
   972 |     let grant_id = GrantId::from_base32(grant)
   973 |         .ok_or_else(|| CliError::Usage("that is not a grant identifier".into()))?;
   974 |     let mut drop = open_drop(context, link).await?;
   975 |     drop.revoke_grant(grant_id).await?;
   976 |     println!("Revoked.");
```

### `crates/fubix-cli/src/main.rs:994`

```text
   990 | // ---------------------------------------------------------------------------
   991 | 
   992 | async fn open_drop<'a>(context: &'a Context, link: &str) -> Result<Drop<'a>> {
   993 |     let capability = app::capability(link)?;
   994 |     let persona = context.persona(capability.scope)?;
   995 |     if context.profile() == ShelfProfile::Ephemeral {
   996 |         return Drop::open(&context.session, capability, persona)
   997 |             .await
   998 |             .map_err(CliError::from);
```

### `crates/fubix-cli/src/main.rs:1004`

```text
  1000 | 
  1001 |     let mut local = context.local()?;
  1002 |     let mut shelf = context.load_shelf(&mut local)?;
  1003 |     let checkpoint = shelf.get(capability.scope).and_then(|entry| entry.checkpoint);
  1004 |     let drop = Drop::open_checked(&context.session, capability, persona, checkpoint)
  1005 |         .await
  1006 |         .map_err(CliError::from)?;
  1007 |     // The old checkpoint was enforced before `open_checked` traversed history;
  1008 |     // record and persist the new one before exposing the Drop to the command.
```

### `crates/fubix-client/src/drop.rs:45`

```text
    41 | 
    42 | use fubix_proto::capability::Capability;
    43 | use fubix_proto::codec::{Decode, Encode};
    44 | use fubix_proto::crypto::{Digest, SymmetricKey};
    45 | use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
    46 | use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    47 | use fubix_proto::objects::{
    48 |     AttributionMode, Audience, Checkpoint, Discriminator, Document, DocumentPatch, GrantRecord,
    49 |     HeadChange, HeadState, ObjectHeader, ObjectKind, PayloadKind, Revision, RevisionBody,
```

### `crates/fubix-client/src/drop.rs:111`

```text
   107 |     /// The revision's hash, which is also its address input.
   108 |     pub hash: Digest,
   109 |     /// The revision itself.
   110 |     pub revision: Revision,
   111 |     /// The author's Sigil, derived locally from the Persona in the revision.
   112 |     pub sigil: Sigil,
   113 |     /// Whether the attestation verified in the Drop's attribution mode.
   114 |     pub attested: bool,
   115 |     /// The audience this revision is hidden from, if any.
```

### `crates/fubix-client/src/drop.rs:113`

```text
   109 |     /// The revision itself.
   110 |     pub revision: Revision,
   111 |     /// The author's Sigil, derived locally from the Persona in the revision.
   112 |     pub sigil: Sigil,
   113 |     /// Whether the attestation verified in the Drop's attribution mode.
   114 |     pub attested: bool,
   115 |     /// The audience this revision is hidden from, if any.
   116 |     pub hidden: Option<Audience>,
   117 |     /// Whether this revision is a current tip.
```

### `crates/fubix-client/src/drop.rs:138`

```text
   134 | #[derive(Debug)]
   135 | pub struct Drop<'a> {
   136 |     session: &'a Session,
   137 |     capability: Capability,
   138 |     persona: PersonaKeys,
   139 |     head: HeadState,
   140 |     head_sealed: SealedObject,
   141 |     revisions: BTreeMap<Digest, Revision>,
   142 |     visibility: BTreeMap<Digest, Audience>,
```

### `crates/fubix-client/src/drop.rs:158`

```text
   154 |     /// the intent in its journal before starting (§6.2.29).
   155 |     pub async fn create(
   156 |         session: &'a Session,
   157 |         secrets: DropSecrets,
   158 |         persona: PersonaKeys,
   159 |         document: &Document,
   160 |         options: DropOptions,
   161 |     ) -> Result<Self> {
   162 |         document.validate()?;
```

### `crates/fubix-client/src/drop.rs:187`

```text
   183 |         let revision = build_revision(
   184 |             options.version,
   185 |             Vec::new(),
   186 |             0,
   187 |             ROOT_GRANT_ID,
   188 |             &persona,
   189 |             now,
   190 |             PayloadKind::Snapshot,
   191 |             document.to_canonical(),
```

### `crates/fubix-client/src/drop.rs:204`

```text
   200 |             &epoch_key,
   201 |             options.padding,
   202 |             &authorities,
   203 |             &secrets.authority,
   204 |             ROOT_GRANT_ID,
   205 |             lifetime.absolute_max_expiry(),
   206 |         )
   207 |         .await?;
   208 | 
```

### `crates/fubix-client/src/drop.rs:231`

```text
   227 |                 sealed.clone(),
   228 |                 authorities,
   229 |                 None,
   230 |                 &secrets.authority.signing_key(),
   231 |                 ROOT_GRANT_ID,
   232 |                 expiry,
   233 |             )
   234 |             .await?;
   235 | 
```

### `crates/fubix-client/src/drop.rs:239`

```text
   235 | 
   236 |         Ok(Self {
   237 |             session,
   238 |             capability,
   239 |             persona,
   240 |             head,
   241 |             head_sealed: sealed,
   242 |             revisions: BTreeMap::from([(revision_hash, revision)]),
   243 |             visibility: BTreeMap::new(),
```

### `crates/fubix-client/src/drop.rs:253`

```text
   249 |     /// Opens an existing Drop from a capability.
   250 |     pub async fn open(
   251 |         session: &'a Session,
   252 |         capability: Capability,
   253 |         persona: PersonaKeys,
   254 |     ) -> Result<Self> {
   255 |         Self::open_checked(session, capability, persona, None).await
   256 |     }
   257 | 
```

### `crates/fubix-client/src/drop.rs:263`

```text
   259 |     /// checkpoint. The check happens before following any history links.
   260 |     pub async fn open_checked(
   261 |         session: &'a Session,
   262 |         capability: Capability,
   263 |         persona: PersonaKeys,
   264 |         checkpoint: Option<Checkpoint>,
   265 |     ) -> Result<Self> {
   266 |         let (head, head_sealed) = fetch_head(session, &capability).await?;
   267 |         if let Some(previous) = checkpoint {
```

### `crates/fubix-client/src/drop.rs:280`

```text
   276 |         };
   277 |         let mut drop = Self {
   278 |             session,
   279 |             capability,
   280 |             persona,
   281 |             head,
   282 |             head_sealed,
   283 |             revisions: BTreeMap::new(),
   284 |             visibility: BTreeMap::new(),
```

### `crates/fubix-client/src/drop.rs:315`

```text
   311 |     pub const fn capability(&self) -> &Capability {
   312 |         &self.capability
   313 |     }
   314 | 
   315 |     /// The Persona this client writes under.
   316 |     pub const fn persona(&self) -> &PersonaKeys {
   317 |         &self.persona
   318 |     }
   319 | 
```

### `crates/fubix-client/src/drop.rs:381`

```text
   377 |             .revisions
   378 |             .iter()
   379 |             .map(|(hash, revision)| RevisionView {
   380 |                 hash: *hash,
   381 |                 sigil: Sigil::from_persona(revision.body.persona),
   382 |                 attested: revision
   383 |                     .verify(self.head.attribution, self.epoch_key(revision.body.key_epoch).ok().as_ref())
   384 |                     .is_ok(),
   385 |                 hidden: self.visibility.get(hash).copied(),
```

### `crates/fubix-client/src/drop.rs:520`

```text
   516 |         let revision = build_revision(
   517 |             self.head.version,
   518 |             parents,
   519 |             self.head.key_epoch,
   520 |             self.grant_id(),
   521 |             &self.persona,
   522 |             self.session.now(),
   523 |             kind,
   524 |             payload,
```

### `crates/fubix-client/src/drop.rs:521`

```text
   517 |             self.head.version,
   518 |             parents,
   519 |             self.head.key_epoch,
   520 |             self.grant_id(),
   521 |             &self.persona,
   522 |             self.session.now(),
   523 |             kind,
   524 |             payload,
   525 |             self.head.attribution,
```

### `crates/fubix-client/src/drop.rs:537`

```text
   533 |             &epoch_key,
   534 |             self.head.padding,
   535 |             &self.authorities(),
   536 |             self.authority_seed()?,
   537 |             self.grant_id(),
   538 |             self.head.absolute_max_expiry,
   539 |         )
   540 |         .await?;
   541 |         self.revisions.insert(hash, revision);
```

### `crates/fubix-client/src/drop.rs:604`

```text
   600 |             event_id: EventId::random()?,
   601 |             target,
   602 |             hidden,
   603 |             audience,
   604 |             actor: self.persona.public(),
   605 |             grant_id: self.grant_id(),
   606 |             client_time: self.session.now(),
   607 |             parent: self.head.visibility_tip,
   608 |         };
```

## Witness and consistency

### `crates/fubix-cli/src/main.rs:33`

```text
    29 | use clap::{Parser, Subcommand, ValueEnum};
    30 | use fubix_client::drop::DropOptions;
    31 | use fubix_client::grants::{Delegate, OfferTerms};
    32 | use fubix_client::shelf::Shelf;
    33 | use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
    34 | use fubix_client::{Drop, ShelfProfile};
    35 | use fubix_proto::crypto::Digest;
    36 | use fubix_proto::ids::{GrantId, InvitationId};
    37 | use fubix_proto::keys::RecoveryKey;
```

### `crates/fubix-cli/src/main.rs:749`

```text
   745 | 
   746 | async fn status(context: &Context, link: &str) -> Result<()> {
   747 |     let drop = open_drop(context, link).await?;
   748 |     // A cryptographically valid receipt is not enough to claim an independent
   749 |     // witness deployment. This client has a local checkpoint but no configured
   750 |     // out-of-band witness operator/pin.
   751 |     let witness = WitnessState::LocalCheckpoint {
   752 |         generation: drop.head().generation,
   753 |         observed_at: context.now(),
```

### `crates/fubix-cli/src/main.rs:761`

```text
   757 |         drop.head(),
   758 |         context.session.network_profile(),
   759 |         context.profile(),
   760 |         ClientIntegrity::NativeUnverified,
   761 |         witness,
   762 |     );
   763 |     print!("{}", render::security(&state, context.style));
   764 | 
   765 |     if !drop.head().grants.is_empty() {
```

### `crates/fubix-client/src/drop.rs:28`

```text
    24 | //! Tampering, reordering, and deletion within the history are detectable, because
    25 | //! each is a hash mismatch. **Withholding the tip is not** (§5.2.3): a service can
    26 | //! serve an older, internally consistent Head, and no amount of hashing inside
    27 | //! that Head reveals it. Detection needs a local checkpoint — which the Shelf
    28 | //! keeps — or an independent witness. The API surfaces both rather than implying
    29 | //! the chain alone is sufficient.
    30 | //!
    31 | //! # Lifetime of the parts
    32 | //!
```

### `crates/fubix-client/src/drop.rs:900`

```text
   896 |             Operation::HeadVisibility => HeadChange::Visibility,
   897 |             Operation::HeadExpiry => HeadChange::Expiry,
   898 |             Operation::HeadRotate => HeadChange::Epoch,
   899 |             Operation::HeadDelegate | Operation::HeadRevoke => HeadChange::Grants,
   900 |             Operation::HeadWitness => HeadChange::Witness,
   901 |             _ => return Err(ClientError::Verification("operation is not a Head transition".into())),
   902 |         };
   903 |         let sealed = fubix_proto::objects::reseal_head(
   904 |             locator,
```

### `crates/fubix-client/src/lib.rs:40`

```text
    36 | //!
    37 | //! It cannot make a hostile application origin safe (§5.1.3). It cannot detect a
    38 | //! service that withholds the newest Head from a device that has never seen this
    39 | //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
    40 | //! keeps, or an independent witness. It cannot retract plaintext a reader already
    41 | //! holds (§15.6). Each of these is stated at the API that would otherwise seem to
    42 | //! promise it.
    43 | 
    44 | #![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
```

### `crates/fubix-client/src/lib.rs:65`

```text
    61 | #[cfg(not(target_family = "wasm"))]
    62 | pub use local::{JournalEntry, LocalStore, Phase};
    63 | pub use session::{Accepted, Clock, Session};
    64 | pub use shelf::{Shelf, ShelfProfile};
    65 | pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
    66 | #[cfg(not(target_family = "wasm"))]
    67 | pub use transport::{HttpConfig, HttpTransport};
    68 | pub use transport::{NetworkProfile, Transport, TransportError};
```

### `crates/fubix-client/src/shelf.rs:290`

```text
   286 |             return Err(ClientError::Verification(
   287 |                 "the service returned a different Head at an already observed generation".into(),
   288 |             ));
   289 |         }
   290 |         if let Some(prior_tree_head) = previous.witness_tree_head {
   291 |             let Some(receipt) = &head.witness else {
   292 |                 return Err(ClientError::Verification(
   293 |                     "the service removed a previously pinned witness receipt".into(),
   294 |                 ));
```

### `crates/fubix-client/src/shelf.rs:298`

```text
   294 |                 ));
   295 |             };
   296 |             if !receipt.verify_for(head, prior_tree_head.witness, Some(&prior_tree_head)) {
   297 |                 return Err(ClientError::Verification(
   298 |                     "the witness receipt is not consistent with the previously pinned tree head"
   299 |                         .into(),
   300 |                 ));
   301 |             }
   302 |         }
```

### `crates/fubix-client/src/shelf.rs:313`

```text
   309 |             head_digest: head.checkpoint_digest(),
   310 |             grant_state_hash: head.grant_state_hash(),
   311 |             absolute_max_expiry: head.absolute_max_expiry,
   312 |             observed_at: now,
   313 |             witness_tree_head: head.witness.as_ref().map(|receipt| receipt.tree_head),
   314 |         }
   315 |     }
   316 | 
   317 |     /// Gives a Drop a local title and tags. Never seen by the service.
```

### `crates/fubix-client/src/status.rs:11`

```text
     7 | //! statement that cannot be dismissed.
     8 | //!
     9 | //! The seven are separate because §18.1 says they are: content confidentiality,
    10 | //! at-rest unlinkability, live unlinkability, source-address privacy,
    11 | //! access-pattern privacy, rollback consistency, and transcript deniability are
    12 | //! independent, and none implies another. A panel that collapses them into one
    13 | //! indicator is not a simplification; it is a false statement.
    14 | 
    15 | use core::fmt;
```

### `crates/fubix-client/src/status.rs:115`

```text
   111 |         matches!(self, Self::Recoverable)
   112 |     }
   113 | }
   114 | 
   115 | /// Whether an independent consistency witness is in use (§13.3).
   116 | #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   117 | #[non_exhaustive]
   118 | pub enum WitnessState {
   119 |     /// No witness. Rollback and equivocation are detectable only against a local
```

### `crates/fubix-client/src/status.rs:129`

```text
   125 |         generation: u64,
   126 |         /// When it was observed, by this device's clock.
   127 |         observed_at: Timestamp,
   128 |     },
   129 |     /// An independent witness has attested to this Drop's history.
   130 |     Witnessed {
   131 |         /// The witness log size at the last checkpoint.
   132 |         tree_size: u64,
   133 |     },
```

### `crates/fubix-client/src/status.rs:148`

```text
   144 |             Self::LocalCheckpoint { .. } => {
   145 |                 "local checkpoint: a version older than the one this device already saw is \
   146 |                  detected; a fork shown only to someone else is not"
   147 |             }
   148 |             Self::Witnessed { .. } => {
   149 |                 "witnessed: an independent log has attested to this history, so rollback and \
   150 |                  split views are detectable — assuming the witness is genuinely independent"
   151 |             }
   152 |         }
```

### `crates/fubix-client/src/status.rs:181`

```text
   177 |     pub network: NetworkProfile,
   178 |     /// How the Shelf is recovered.
   179 |     pub shelf: ShelfProfile,
   180 |     /// Whether rollback is detectable.
   181 |     pub witness: WitnessState,
   182 |     /// How edits are attributed.
   183 |     pub attribution: AttributionMode,
   184 |     /// What this capability may do.
   185 |     pub authority: AuthorityState,
```

### `crates/fubix-client/src/status.rs:196`

```text
   192 |         head: &fubix_proto::objects::HeadState,
   193 |         network: NetworkProfile,
   194 |         shelf: ShelfProfile,
   195 |         client_integrity: ClientIntegrity,
   196 |         witness: WitnessState,
   197 |     ) -> Self {
   198 |         Self {
   199 |             suite: capability.version.suite,
   200 |             client_integrity,
```

### `crates/fubix-client/src/status.rs:203`

```text
   199 |             suite: capability.version.suite,
   200 |             client_integrity,
   201 |             network,
   202 |             shelf,
   203 |             witness,
   204 |             attribution: head.attribution,
   205 |             authority: AuthorityState {
   206 |                 tier: capability.tier(),
   207 |                 rights: capability.rights,
```

### `crates/fubix-client/src/status.rs:257`

```text
   253 |                 detail: self.shelf.statement(),
   254 |             },
   255 |             StatusRow {
   256 |                 label: "history",
   257 |                 value: match self.witness {
   258 |                     WitnessState::None => "no rollback protection".into(),
   259 |                     WitnessState::LocalCheckpoint { generation, .. } => {
   260 |                         format!("local checkpoint at generation {generation}")
   261 |                     }
```

### `crates/fubix-client/src/status.rs:266`

```text
   262 |                     WitnessState::Witnessed { tree_size } => {
   263 |                         format!("witnessed at log size {tree_size}")
   264 |                     }
   265 |                 },
   266 |                 detail: self.witness.statement(),
   267 |             },
   268 |             StatusRow {
   269 |                 label: "attribution",
   270 |                 value: self.attribution.to_string(),
```

### `crates/fubix-client/src/status.rs:366`

```text
   362 |             &head,
   363 |             network,
   364 |             ShelfProfile::Recoverable,
   365 |             integrity,
   366 |             WitnessState::None,
   367 |         )
   368 |     }
   369 | 
   370 |     #[test]
```

### `crates/fubix-client/src/status.rs:453`

```text
   449 |         assert!(row.detail.contains("cannot be upgraded"));
   450 |     }
   451 | 
   452 |     #[test]
   453 |     fn shelf_and_witness_profiles_state_their_limits() {
   454 |         assert!(ShelfProfile::Recoverable.recovers_from_root());
   455 |         assert!(!ShelfProfile::LocalOnly.recovers_from_root());
   456 |         assert!(ShelfProfile::Recoverable.statement().contains("group"));
   457 |         assert!(WitnessState::None.statement().contains("nothing here would notice"));
```

### `crates/fubix-client/src/status.rs:457`

```text
   453 |     fn shelf_and_witness_profiles_state_their_limits() {
   454 |         assert!(ShelfProfile::Recoverable.recovers_from_root());
   455 |         assert!(!ShelfProfile::LocalOnly.recovers_from_root());
   456 |         assert!(ShelfProfile::Recoverable.statement().contains("group"));
   457 |         assert!(WitnessState::None.statement().contains("nothing here would notice"));
   458 |         assert!(
   459 |             WitnessState::LocalCheckpoint {
   460 |                 generation: 3,
   461 |                 observed_at: Timestamp::EPOCH,
```

### `crates/fubix-client/tests/protocol.rs:22`

```text
    18 | use fubix_client::drop::DropOptions;
    19 | use fubix_client::grants::{Delegate, OfferTerms};
    20 | use fubix_client::session::Clock;
    21 | use fubix_client::shelf::Shelf;
    22 | use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
    23 | use fubix_client::transport::{BoxFuture, NetworkProfile, Transport, TransportError};
    24 | use fubix_client::{ClientError, Drop, Session};
    25 | use fubix_proto::capability::Capability;
    26 | use fubix_proto::ids::InvitationId;
```

### `crates/fubix-client/tests/protocol.rs:644`

```text
   640 |         drop.head(),
   641 |         harness.session.network_profile(),
   642 |         fubix_client::ShelfProfile::Recoverable,
   643 |         ClientIntegrity::SignedNative,
   644 |         WitnessState::LocalCheckpoint { generation: drop.head().generation, observed_at: T0 },
   645 |     );
   646 |     let rows = panel.rows();
   647 |     assert_eq!(rows.len(), 7);
   648 |     assert!(rows.iter().any(|row| row.label == "authority" && row.value.contains("control")));
```

### `crates/fubix-proto/src/crypto/hash.rs:6`

```text
     2 | //!
     3 | //! Two hash functions are used, each where the architecture specifies it:
     4 | //!
     5 | //! * **BLAKE3** for object hashes, revision-DAG parent references, body hashes,
     6 | //!   Merkle witness nodes, and request body digests — everything performance
     7 | //!   sensitive and internal to this protocol;
     8 | //! * **SHA-256** where §8, §11.2 and §12 name it explicitly (HKDF, HMAC slot
     9 | //!   locators, and the Sigil seed), so that an independent implementation can
    10 | //!   reproduce those values from the specification text alone.
```

### `crates/fubix-proto/src/labels.rs:118`

```text
   114 | /// Hash of the visibility logical Head cell.
   115 | pub const HEAD_VISIBILITY: &[u8] = b"fubix/head-visibility-v3";
   116 | /// Hash of the encrypted Grant-state Head cell.
   117 | pub const HEAD_GRANTS: &[u8] = b"fubix/head-grants-v3";
   118 | /// Hash of the witness logical Head cell.
   119 | pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v3";
   120 | /// Hash of immutable Head policy and lifetime fields.
   121 | pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v3";
   122 | 
```

### `crates/fubix-proto/src/labels.rs:123`

```text
   119 | pub const HEAD_WITNESS: &[u8] = b"fubix/head-witness-v3";
   120 | /// Hash of immutable Head policy and lifetime fields.
   121 | pub const HEAD_IMMUTABLE: &[u8] = b"fubix/head-immutable-v3";
   122 | 
   123 | /// Merkle leaf prefix for the consistency witness (RFC 9162 §2.1.1).
   124 | pub const WITNESS_LEAF: &[u8] = b"fubix/witness-leaf-v3";
   125 | /// Merkle interior-node prefix for the consistency witness.
   126 | pub const WITNESS_NODE: &[u8] = b"fubix/witness-node-v3";
   127 | /// Signature over a signed tree head.
```

### `crates/fubix-proto/src/labels.rs:187`

```text
   183 |             super::HEAD_GENERATION,
   184 |             super::HEAD_SELECTION,
   185 |             super::HEAD_VISIBILITY,
   186 |             super::HEAD_GRANTS,
   187 |             super::HEAD_WITNESS,
   188 |             super::HEAD_IMMUTABLE,
   189 |             super::WITNESS_LEAF,
   190 |             super::WITNESS_NODE,
   191 |             super::WITNESS_TREE_HEAD,
```

### `crates/fubix-proto/src/lib.rs:19`

```text
    15 | //! ## What the protocol guarantees, and what it does not
    16 | //!
    17 | //! The architecture is explicit that confidentiality, at-rest unlinkability,
    18 | //! live unlinkability, source-address privacy, access-pattern privacy, rollback
    19 | //! consistency, and transcript deniability are **seven separate properties, none
    20 | //! of which implies another** (§18.1). This crate implements mechanisms for the
    21 | //! first, second, sixth and seventh; the remaining three are deployment
    22 | //! properties that no amount of client-side cryptography can supply, and the API
    23 | //! is shaped so that a caller cannot accidentally claim them.
```

### `crates/fubix-proto/src/lib.rs:43`

```text
    39 | //! | [`capability`] | Read / Edit / Control capabilities and link handling | §10 |
    40 | //! | [`padding`] | Length-class padding for stored objects and network frames | §20 |
    41 | //! | [`objects`] | Revisions, Heads, visibility events, Grants, catalog slots | §13, §15 |
    42 | //! | [`wire`] | Request contexts, signed mutations, uniform responses | §16 |
    43 | //! | [`witness`] | Append-only Merkle consistency witness | §13.3, RFC 9162 |
    44 | //!
    45 | //! ## Honesty
    46 | //!
    47 | //! The protocol does not claim absolute anonymity, guaranteed recipient-side
```

### `crates/fubix-proto/src/lib.rs:70`

```text
    66 | pub mod suite;
    67 | pub mod time;
    68 | 
    69 | pub mod wire;
    70 | pub mod witness;
    71 | 
    72 | pub use capability::{Capability, CapabilityError, ContentAccess, Tier};
    73 | pub use codec::{Decode, Encode};
    74 | pub use crypto::{Digest, Secret, Signature, SigningKey, SymmetricKey, VerifyingKey};
```

### `crates/fubix-proto/src/objects/catalog.rs:41`

```text
    37 | use crate::labels;
    38 | use crate::rights::Rights;
    39 | use crate::suite::Version;
    40 | use crate::time::{Duration, MAX_LIFETIME_SECS, Timestamp};
    41 | use crate::witness::SignedTreeHead;
    42 | 
    43 | /// Length of one recovery epoch: seven days.
    44 | pub const EPOCH_SECS: u64 = 7 * 24 * 3600;
    45 | 
```

### `crates/fubix-proto/src/objects/catalog.rs:221`

```text
   217 |     /// The immutable lifetime boundary observed for the Drop.
   218 |     pub absolute_max_expiry: Timestamp,
   219 |     /// When the observation was made, by the client's own clock.
   220 |     pub observed_at: Timestamp,
   221 |     /// Last verified witness tree head, pinned locally on first observation.
   222 |     pub witness_tree_head: Option<SignedTreeHead>,
   223 | }
   224 | 
   225 | impl Encode for Checkpoint {
```

### `crates/fubix-proto/src/objects/catalog.rs:233`

```text
   229 |         self.head_digest.encode(map.key(2));
   230 |         self.grant_state_hash.encode(map.key(3));
   231 |         self.absolute_max_expiry.encode(map.key(4));
   232 |         self.observed_at.encode(map.key(5));
   233 |         match self.witness_tree_head {
   234 |             None => map.key(6).null(),
   235 |             Some(tree_head) => tree_head.encode(map.key(6)),
   236 |         }
   237 |         map.finish();
```

### `crates/fubix-proto/src/objects/catalog.rs:249`

```text
   245 |         let head_digest = Digest::decode(map.key(2)?)?;
   246 |         let grant_state_hash = Digest::decode(map.key(3)?)?;
   247 |         let absolute_max_expiry = Timestamp::decode(map.key(4)?)?;
   248 |         let observed_at = Timestamp::decode(map.key(5)?)?;
   249 |         let witness_tree_head = map.key(6)?.option(SignedTreeHead::decode)?;
   250 |         map.end()?;
   251 |         Ok(Self {
   252 |             generation,
   253 |             head_digest,
```

### `crates/fubix-proto/src/objects/catalog.rs:257`

```text
   253 |             head_digest,
   254 |             grant_state_hash,
   255 |             absolute_max_expiry,
   256 |             observed_at,
   257 |             witness_tree_head,
   258 |         })
   259 |     }
   260 | }
   261 | 
```

### `crates/fubix-proto/src/objects/catalog.rs:640`

```text
   636 |             head_digest: Digest::from_bytes([3; 32]),
   637 |             grant_state_hash: Digest::from_bytes([4; 32]),
   638 |             absolute_max_expiry: entry.absolute_max_expiry,
   639 |             observed_at: NOW,
   640 |             witness_tree_head: None,
   641 |         });
   642 |         slot = slot.upsert(entry).unwrap();
   643 |         assert_eq!(CatalogSlot::from_canonical(&slot.to_canonical()).unwrap(), slot);
   644 |     }
```

### `crates/fubix-proto/src/objects/head.rs:5`

```text
     1 | //! The encrypted, generation-controlled Head of a Drop (§13.3).
     2 | //!
     3 | //! The Head is the only mutable object in a Drop. It names the current revision
     4 | //! head or heads, the visibility chain tip, the Grant set, the content epoch, the
     5 | //! expiry, and — when a witness is configured — the last consistency checkpoint.
     6 | //!
     7 | //! # Why a Head, and why compare-and-swap
     8 | //!
     9 | //! §6.2.5 records the failure: a server that accepts a mutation capability and
```

### `crates/fubix-proto/src/objects/head.rs:27`

```text
    23 | //! checkpoint. It does **not** let a clean client with no prior state distinguish
    24 | //! the latest valid Head from an older valid Head. A malicious server can serve a
    25 | //! consistent older generation, or serve different generations to different
    26 | //! readers, and no amount of hashing inside the Head detects it. That requires a
    27 | //! local checkpoint, gossip, or an independent append-only witness — hence
    28 | //! [`WitnessCheckpoint`], and hence the honest wording in the security-state panel.
    29 | 
    30 | use crate::codec::{self, Decode, Encode, Reader, Writer};
    31 | use crate::crypto::{Digest, VerifyingKey, hash};
```

### `crates/fubix-proto/src/objects/head.rs:38`

```text
    34 | use crate::padding::Profile;
    35 | use crate::rights::Rights;
    36 | use crate::suite::Version;
    37 | use crate::time::{Lifetime, Timestamp};
    38 | use crate::witness::{MAX_PROOF_LEN, SignedTreeHead, leaf_hash, verify_consistency, verify_inclusion};
    39 | 
    40 | use super::grant::{GrantRecord, MAX_GRANTS};
    41 | use super::revision::AttributionMode;
    42 | 
```

### `crates/fubix-proto/src/objects/head.rs:63`

```text
    59 |     /// Commitment to the visibility-log tip.
    60 |     pub visibility: Digest,
    61 |     /// Commitment to the complete Grant state.
    62 |     pub grants: Digest,
    63 |     /// Commitment to the optional witness receipt.
    64 |     pub witness: Digest,
    65 |     /// Commitment to immutable Head policy and lifetime fields.
    66 |     pub immutable: Digest,
    67 | }
```

### `crates/fubix-proto/src/objects/head.rs:76`

```text
    72 |         self.generation.encode(map.key(1));
    73 |         self.revision_selection.encode(map.key(2));
    74 |         self.visibility.encode(map.key(3));
    75 |         self.grants.encode(map.key(4));
    76 |         self.witness.encode(map.key(5));
    77 |         self.immutable.encode(map.key(6));
    78 |         map.finish();
    79 |     }
    80 | }
```

### `crates/fubix-proto/src/objects/head.rs:89`

```text
    85 |         let generation = Digest::decode(map.key(1)?)?;
    86 |         let revision_selection = Digest::decode(map.key(2)?)?;
    87 |         let visibility = Digest::decode(map.key(3)?)?;
    88 |         let grants = Digest::decode(map.key(4)?)?;
    89 |         let witness = Digest::decode(map.key(5)?)?;
    90 |         let immutable = Digest::decode(map.key(6)?)?;
    91 |         map.end()?;
    92 |         Ok(Self { generation, revision_selection, visibility, grants, witness, immutable })
    93 |     }
```

### `crates/fubix-proto/src/objects/head.rs:98`

```text
    94 | }
    95 | 
    96 | /// A signed commitment from an independent consistency witness (§13.3, RFC 9162).
    97 | ///
    98 | /// The witness observes a hash of the Head and appends it to a public
    99 | /// append-only log. It does not learn the Drop's content, its locator, or its
   100 | /// reader set — only an opaque commitment. What it provides is the ability to
   101 | /// detect a server that rolls a Drop back, or shows two readers different
   102 | /// histories, by comparing what the witness attested with what the server served.
```

### `crates/fubix-proto/src/objects/head.rs:108`

```text
   104 | /// §24.10 records the tradeoff honestly: a witness creates durable public
   105 | /// commitments and timestamps, which is exactly what a deniable-mode user does
   106 | /// not want. It is therefore optional and per-Drop.
   107 | #[derive(Debug, Clone, PartialEq, Eq)]
   108 | pub struct WitnessCheckpoint {
   109 |     /// Generation of the specific Head represented by this receipt.
   110 |     pub head_generation: u64,
   111 |     /// Commitment to that Head, excluding this receipt to avoid recursion.
   112 |     pub head_commitment: Digest,
```

## WASM and release integrity

### `crates/fubix-cli/src/app.rs:90`

```text
    86 | 
    87 |     /// The Persona for one Drop.
    88 |     ///
    89 |     /// Derived from the root and the Drop's scope nonce (§12), so a recovered
    90 |     /// Shelf reproduces the same signing identity — and therefore the same Sigil —
    91 |     /// that collaborators already recognise. Without a Recovery Key there is no
    92 |     /// continuity to reproduce, and a fresh Persona is generated.
    93 |     pub(crate) fn persona(&self, scope: DropScope) -> Result<PersonaKeys> {
    94 |         match &self.recovery {
```

### `crates/fubix-cli/src/envelope.rs:12`

```text
     8 | //!
     9 | //! The prefix is part of the checksummed input, so a token cannot be relabelled.
    10 | 
    11 | use fubix_proto::codec::{Decode, Encode, Reader, Writer};
    12 | use fubix_proto::crypto::{Signature, VerifyingKey, hash};
    13 | 
    14 | use crate::error::{CliError, Result};
    15 | 
    16 | /// Prefix for an Invitation.
```

### `crates/fubix-cli/src/envelope.rs:18`

```text
    14 | use crate::error::{CliError, Result};
    15 | 
    16 | /// Prefix for an Invitation.
    17 | pub(crate) const INVITATION: &str = "fbxinv1";
    18 | /// Prefix for a signed Grant offer.
    19 | pub(crate) const OFFER: &str = "fbxoff1";
    20 | /// Prefix for a completed, countersigned Grant.
    21 | pub(crate) const GRANT: &str = "fbxgrt1";
    22 | 
```

### `crates/fubix-cli/src/envelope.rs:67`

```text
    63 |         _ => "fubix",
    64 |     }
    65 | }
    66 | 
    67 | /// A Grant offer together with the grantor's Persona and signature.
    68 | ///
    69 | /// The three travel as one token because a delegate needs all three to verify:
    70 | /// the offer says what is being granted, the Persona says who is granting it, and
    71 | /// the signature ties the two together (§15.2).
```

### `crates/fubix-cli/src/envelope.rs:73`

```text
    69 | /// The three travel as one token because a delegate needs all three to verify:
    70 | /// the offer says what is being granted, the Persona says who is granting it, and
    71 | /// the signature ties the two together (§15.2).
    72 | #[derive(Debug, Clone, PartialEq, Eq)]
    73 | pub(crate) struct SignedOffer {
    74 |     /// The offer.
    75 |     pub offer: fubix_proto::objects::GrantOffer,
    76 |     /// The grantor's Persona for this Drop.
    77 |     pub grantor_persona: VerifyingKey,
```

### `crates/fubix-cli/src/envelope.rs:82`

```text
    78 |     /// The grantor's signature over the canonical offer.
    79 |     pub signature: Signature,
    80 | }
    81 | 
    82 | impl Encode for SignedOffer {
    83 |     fn encode(&self, writer: &mut Writer) {
    84 |         let mut map = writer.map(3);
    85 |         self.offer.encode(map.key(1));
    86 |         self.grantor_persona.encode(map.key(2));
```

### `crates/fubix-cli/src/envelope.rs:92`

```text
    88 |         map.finish();
    89 |     }
    90 | }
    91 | 
    92 | impl Decode for SignedOffer {
    93 |     fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
    94 |         let mut map = reader.map()?;
    95 |         let offer = fubix_proto::objects::GrantOffer::decode(map.key(1)?)?;
    96 |         let grantor_persona = VerifyingKey::decode(map.key(2)?)?;
```

### `crates/fubix-cli/src/envelope.rs:97`

```text
    93 |     fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
    94 |         let mut map = reader.map()?;
    95 |         let offer = fubix_proto::objects::GrantOffer::decode(map.key(1)?)?;
    96 |         let grantor_persona = VerifyingKey::decode(map.key(2)?)?;
    97 |         let signature = Signature::decode(map.key(3)?)?;
    98 |         map.end()?;
    99 |         Ok(Self { offer, grantor_persona, signature })
   100 |     }
   101 | }
```

### `crates/fubix-cli/src/envelope.rs:106`

```text
   102 | 
   103 | #[cfg(test)]
   104 | mod tests {
   105 |     use super::*;
   106 |     use fubix_proto::crypto::{SigningKey, SymmetricKey};
   107 |     use fubix_proto::ids::InvitationId;
   108 |     use fubix_proto::objects::Invitation;
   109 |     use fubix_proto::rights::Rights;
   110 |     use fubix_proto::suite::{Suite, Version};
```

### `crates/fubix-cli/src/envelope.rs:163`

```text
   159 |         assert!(decode::<Invitation>(INVITATION, &mistyped).is_err());
   160 |     }
   161 | 
   162 |     #[test]
   163 |     fn signed_offers_round_trip() {
   164 |         let key = SigningKey::from_seed(&SymmetricKey::new([5; 32]));
   165 |         let secrets = fubix_proto::keys::DropSecrets::generate().unwrap();
   166 |         let capabilities = fubix_proto::objects::WrappedCapabilities {
   167 |             scope: secrets.scope,
```

### `crates/fubix-cli/src/envelope.rs:187`

```text
   183 |             0,
   184 |             &capabilities,
   185 |         )
   186 |         .unwrap();
   187 |         let signed = SignedOffer {
   188 |             grantor_persona: key.verifying_key(),
   189 |             signature: key.sign(fubix_proto::labels::GRANT_OFFER_SIGNATURE, &offer.to_canonical()),
   190 |             offer,
   191 |         };
```

### `crates/fubix-cli/src/envelope.rs:193`

```text
   189 |             signature: key.sign(fubix_proto::labels::GRANT_OFFER_SIGNATURE, &offer.to_canonical()),
   190 |             offer,
   191 |         };
   192 |         let token = encode(OFFER, &signed);
   193 |         assert_eq!(decode::<SignedOffer>(OFFER, &token).unwrap(), signed);
   194 |     }
   195 | }
```

### `crates/fubix-cli/src/main.rs:4`

```text
     1 | //! `fubix` — the command-line client.
     2 | //!
     3 | //! This is the native profile of §19.2. It is not served afresh by the service it
     4 | //! talks to, but this repository supplies no signed-release or update-verification
     5 | //! system, so provenance remains explicitly unverified.
     6 | //!
     7 | //! The interface follows the constraints §11 of the requirements report places on
     8 | //! *any* fubix interface, not only a graphical one:
```

### `crates/fubix-cli/src/main.rs:269`

```text
   265 | }
   266 | 
   267 | #[derive(Debug, Clone, Copy, ValueEnum)]
   268 | enum Attribution {
   269 |     /// Per-Drop signatures. Transferable, permanent evidence of authorship.
   270 |     Audit,
   271 |     /// A shared tag proving only that some reader produced the edit.
   272 |     GroupAmbiguous,
   273 |     /// No authorship claim at all.
```

### `crates/fubix-cli/src/main.rs:737`

```text
   733 |             drop.capability().to_read_only(drop.head().key_epoch)?
   734 |         }
   735 |         ShareTier::Control => {
   736 |             // An editor key cannot be relabelled as control. Scoped edit access
   737 |             // is issued only through the countersigned Grant workflow.
   738 |             capability.require(Rights::CONTROLLER)?;
   739 |             capability
   740 |         }
   741 |     };
```

### `crates/fubix-cli/src/main.rs:914`

```text
   910 |         max_delegation_depth: 0,
   911 |         epochs: vec![drop.head().key_epoch],
   912 |     };
   913 |     let grant_id = GrantId::random()?;
   914 |     let (offer, signature) = drop.offer_grant(&invitation, &terms, grant_id)?;
   915 |     let signed = envelope::SignedOffer {
   916 |         offer,
   917 |         grantor_persona: drop.persona().public(),
   918 |         signature,
```

### `crates/fubix-cli/src/main.rs:923`

```text
   919 |     };
   920 | 
   921 |     println!("{}", context.style.strong("Grant offer"));
   922 |     println!();
   923 |     println!("  {}", context.style.accent(&envelope::encode(envelope::OFFER, &signed)));
   924 |     println!();
   925 |     println!(
   926 |         "{}",
   927 |         context.style.dim(
```

### `crates/fubix-cli/src/main.rs:936`

```text
   932 |     Ok(())
   933 | }
   934 | 
   935 | fn countersign(context: &Context, offer: &str) -> Result<()> {
   936 |     let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
   937 |     let roots = context.roots()?;
   938 |     let delegate = Delegate::invite(
   939 |         &roots.device_root,
   940 |         signed.offer.invitation_id,
```

### `crates/fubix-cli/src/main.rs:940`

```text
   936 |     let signed: envelope::SignedOffer = envelope::decode(envelope::OFFER, offer)?;
   937 |     let roots = context.roots()?;
   938 |     let delegate = Delegate::invite(
   939 |         &roots.device_root,
   940 |         signed.offer.invitation_id,
   941 |         signed.offer.version.suite,
   942 |         signed.offer.rights,
   943 |         signed.offer.valid_until,
   944 |         "",
```

### `crates/fubix-cli/src/main.rs:949`

```text
   945 |     );
   946 | 
   947 |     // The Persona is per-Drop, so it can only be derived once the offer's scope
   948 |     // is known (§12).
   949 |     let scope = delegate.inspect(&signed.offer)?.scope;
   950 |     let persona = context.persona(scope)?;
   951 | 
   952 |     let (grant, capability) = delegate.countersign(
   953 |         signed.offer,
```

### `crates/fubix-cli/src/main.rs:953`

```text
   949 |     let scope = delegate.inspect(&signed.offer)?.scope;
   950 |     let persona = context.persona(scope)?;
   951 | 
   952 |     let (grant, capability) = delegate.countersign(
   953 |         signed.offer,
   954 |         Some(signed.grantor_persona),
   955 |         Some(signed.signature),
   956 |         Rights::CONTROLLER,
   957 |         context.now(),
```

### `crates/fubix-cli/src/main.rs:961`

```text
   957 |         context.now(),
   958 |         &persona,
   959 |     )?;
   960 | 
   961 |     println!("{}", context.style.strong("Countersigned"));
   962 |     println!();
   963 |     print!("{}", render::share(&capability, &context.origin, context.style));
   964 |     println!();
   965 |     println!("Send this back so the grantor can install it:");
```

### `crates/fubix-client/src/drop.rs:230`

```text
   226 |                 head_locator,
   227 |                 sealed.clone(),
   228 |                 authorities,
   229 |                 None,
   230 |                 &secrets.authority.signing_key(),
   231 |                 ROOT_GRANT_ID,
   232 |                 expiry,
   233 |             )
   234 |             .await?;
```

### `crates/fubix-client/src/drop.rs:610`

```text
   606 |             client_time: self.session.now(),
   607 |             parent: self.head.visibility_tip,
   608 |         };
   609 |         let event = match self.head.attribution {
   610 |             AttributionMode::Audit => VisibilityEvent::sign(body, self.persona.signing_key()),
   611 |             AttributionMode::GroupAmbiguous => VisibilityEvent::tag_group(body, &epoch_key),
   612 |             _ => VisibilityEvent::unattributed(body),
   613 |         };
   614 |         let hash = event.hash();
```

### `crates/fubix-client/src/drop.rs:638`

```text
   634 |                 locator,
   635 |                 sealed,
   636 |                 self.authorities(),
   637 |                 Some(self.locator()?),
   638 |                 &self.authority_seed()?.signing_key(),
   639 |                 self.grant_id(),
   640 |                 self.head.absolute_max_expiry,
   641 |             )
   642 |             .await?;
```

### `crates/fubix-client/src/drop.rs:691`

```text
   687 |         &self,
   688 |         invitation: &fubix_proto::objects::Invitation,
   689 |         terms: &crate::grants::OfferTerms,
   690 |         grant_id: GrantId,
   691 |     ) -> Result<(fubix_proto::objects::GrantOffer, fubix_proto::crypto::Signature)> {
   692 |         self.capability.require(Rights::DELEGATE)?;
   693 |         let mut epoch_keys = BTreeMap::new();
   694 |         for epoch in &terms.epochs {
   695 |             epoch_keys.insert(*epoch, self.epoch_key(*epoch)?);
```

### `crates/fubix-client/src/drop.rs:727`

```text
   723 |         parent: &fubix_proto::objects::Grant,
   724 |         invitation: &fubix_proto::objects::Invitation,
   725 |         terms: &crate::grants::OfferTerms,
   726 |         grant_id: GrantId,
   727 |     ) -> Result<(fubix_proto::objects::GrantOffer, fubix_proto::crypto::Signature)> {
   728 |         self.capability.require(Rights::DELEGATE)?;
   729 |         let parent_record = self
   730 |             .head
   731 |             .grant(parent.record().grant_id)
```

### `crates/fubix-client/src/drop.rs:762`

```text
   758 |             parent,
   759 |         )
   760 |     }
   761 | 
   762 |     /// Records a countersigned Grant against the Drop and registers its key.
   763 |     pub async fn install_grant(&mut self, grant: &fubix_proto::objects::Grant) -> Result<()> {
   764 |         if self.grant_id() != ROOT_GRANT_ID {
   765 |             return Err(ClientError::Unauthorized);
   766 |         }
```

### `crates/fubix-client/src/drop.rs:842`

```text
   838 |                 Operation::Purge,
   839 |                 self.locator()?,
   840 |                 targets,
   841 |                 self.head.generation,
   842 |                 &self.authority_seed()?.signing_key(),
   843 |                 self.grant_id(),
   844 |             )
   845 |             .await
   846 |             .map(|_| ())
```

### `crates/fubix-client/src/drop.rs:862`

```text
   858 |                 Operation::Purge,
   859 |                 self.locator()?,
   860 |                 targets,
   861 |                 self.head.generation,
   862 |                 &self.authority_seed()?.signing_key(),
   863 |                 self.grant_id(),
   864 |             )
   865 |             .await
   866 |             .map(|_| ())
```

### `crates/fubix-client/src/drop.rs:883`

```text
   879 |                 Operation::Delete,
   880 |                 self.locator()?,
   881 |                 targets,
   882 |                 self.head.generation,
   883 |                 &self.authority_seed()?.signing_key(),
   884 |                 self.grant_id(),
   885 |             )
   886 |             .await
   887 |             .map(|_| ())
```

### `crates/fubix-client/src/drop.rs:928`

```text
   924 |                 locator,
   925 |                 self.head.generation,
   926 |                 sealed,
   927 |                 authorities,
   928 |                 &self.authority_seed()?.signing_key(),
   929 |                 self.grant_id(),
   930 |                 next.expiry,
   931 |             )
   932 |             .await?;
```

### `crates/fubix-client/src/drop.rs:1091`

```text
  1087 |         attachments: Vec::new(),
  1088 |     };
  1089 |     body.validate().map_err(|error| ClientError::Verification(error.to_string()))?;
  1090 |     Ok(match attribution {
  1091 |         AttributionMode::Audit => Revision::sign(body, persona.signing_key()),
  1092 |         AttributionMode::GroupAmbiguous => Revision::tag_group(body, epoch_key),
  1093 |         // Any mode this build does not implement produces no attribution claim
  1094 |         // rather than a weaker one silently substituted for the one asked for.
  1095 |         _ => Revision::unattributed(body),
```

### `crates/fubix-client/src/drop.rs:1133`

```text
  1129 |             locator,
  1130 |             sealed,
  1131 |             authorities.to_vec(),
  1132 |             Some(locator_key.head()),
  1133 |             &seed.signing_key(),
  1134 |             grant,
  1135 |             expiry,
  1136 |         )
  1137 |         .await?;
```

### `crates/fubix-client/src/grants.rs:16`

```text
    12 | //! ```
    13 | //!
    14 | //! The delegate generates its own authorization keypair, so the grantor creates
    15 | //! authority for the delegate without ever holding a copy of it. §6.2.10 records
    16 | //! what happens without step 1's signature — anyone could mint a Grant naming any
    17 | //! sender — and §6.2.13 records what happens without step 3: "Countersign"
    18 | //! becomes a product word with no cryptography behind it.
    19 | //!
    20 | //! The out-of-band channel matters. An Invitation is not secret, but an attacker
```

### `crates/fubix-client/src/grants.rs:28`

```text
    24 | 
    25 | use std::collections::BTreeMap;
    26 | 
    27 | use fubix_proto::capability::{AuthorityGrant, Capability, ContentAccess};
    28 | use fubix_proto::crypto::{Signature, SymmetricKey, hpke};
    29 | use fubix_proto::ids::{GrantId, InvitationId};
    30 | use fubix_proto::keys::{AuthoritySeed, PersonaKeys};
    31 | use fubix_proto::objects::{
    32 |     AttributionMode, Grant, GrantAcceptance, GrantOffer, GrantRecord, Invitation, TargetScope,
```

### `crates/fubix-client/src/grants.rs:99`

```text
    95 | 
    96 |     /// Verifies an offer and countersigns it, yielding the Grant and a usable
    97 |     /// capability.
    98 |     ///
    99 |     /// The offer's signature, its rights, its validity window, and the
   100 |     /// capabilities it seals are all checked *before* anything is accepted. A
   101 |     /// delegate that stores first and verifies later has already accepted.
   102 |     pub fn countersign(
   103 |         &self,
```

### `crates/fubix-client/src/grants.rs:106`

```text
   102 |     pub fn countersign(
   103 |         &self,
   104 |         offer: GrantOffer,
   105 |         grantor_persona: Option<fubix_proto::crypto::VerifyingKey>,
   106 |         grantor_signature: Option<Signature>,
   107 |         root_rights: Rights,
   108 |         now: Timestamp,
   109 |         persona: &PersonaKeys,
   110 |     ) -> Result<(Grant, Capability)> {
```

### `crates/fubix-client/src/grants.rs:114`

```text
   110 |     ) -> Result<(Grant, Capability)> {
   111 |         self.countersign_inner(
   112 |             offer,
   113 |             grantor_persona,
   114 |             grantor_signature,
   115 |             None,
   116 |             root_rights,
   117 |             now,
   118 |             persona,
```

### `crates/fubix-client/src/grants.rs:127`

```text
   123 |     pub fn countersign_subgrant(
   124 |         &self,
   125 |         offer: GrantOffer,
   126 |         grantor_persona: fubix_proto::crypto::VerifyingKey,
   127 |         grantor_signature: Signature,
   128 |         parent: &Grant,
   129 |         now: Timestamp,
   130 |         persona: &PersonaKeys,
   131 |     ) -> Result<(Grant, Capability)> {
```

### `crates/fubix-client/src/grants.rs:135`

```text
   131 |     ) -> Result<(Grant, Capability)> {
   132 |         self.countersign_inner(
   133 |             offer,
   134 |             Some(grantor_persona),
   135 |             Some(grantor_signature),
   136 |             Some(parent),
   137 |             parent.offer.rights,
   138 |             now,
   139 |             persona,
```

### `crates/fubix-client/src/grants.rs:148`

```text
   144 |     fn countersign_inner(
   145 |         &self,
   146 |         offer: GrantOffer,
   147 |         grantor_persona: Option<fubix_proto::crypto::VerifyingKey>,
   148 |         grantor_signature: Option<Signature>,
   149 |         parent: Option<&Grant>,
   150 |         root_rights: Rights,
   151 |         now: Timestamp,
   152 |         persona: &PersonaKeys,
```

### `crates/fubix-client/src/grants.rs:163`

```text
   159 |             ));
   160 |         }
   161 | 
   162 |         let capabilities = offer.unwrap_capabilities(&self.hpke_private)?;
   163 |         let acceptance = GrantAcceptance::sign(&offer, persona.signing_key(), now);
   164 |         let grant = Grant { offer, grantor_signature, grantor_persona, acceptance };
   165 |         grant.verify(parent, root_rights, now)?;
   166 | 
   167 |         let capability = capability_from(&grant, &capabilities, &self.authority)?;
```

### `crates/fubix-client/src/grants.rs:177`

```text
   173 |         &self.authority
   174 |     }
   175 | }
   176 | 
   177 | /// Builds the capability a delegate holds after countersigning.
   178 | fn capability_from(
   179 |     grant: &Grant,
   180 |     capabilities: &WrappedCapabilities,
   181 |     authority: &AuthoritySeed,
```

### `crates/fubix-client/src/grants.rs:262`

```text
   258 |     available: Rights,
   259 |     content_key_epoch: u32,
   260 |     grantor_persona: &PersonaKeys,
   261 |     now: Timestamp,
   262 | ) -> Result<(GrantOffer, Signature)> {
   263 |     make_offer_inner(
   264 |         version,
   265 |         grant_id,
   266 |         scope,
```
