# Fubix protocol-v10 static source evidence

- Original tree: `/mnt/data/qwe1_audit`
- Patched tree: `/mnt/data/qwe1_fixed`
- Modified/non-identical files: **0**

## Modified paths


## Relevant unchanged file: `docs/fubix-v9-catalog-clock-purge-model.py`

Lines 1–11:

```text
     1  #!/usr/bin/env python3
     2  """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
     3  
     4  EPOCH_SECS = 7 * 24 * 3600
     5  MAX_LIFETIME_SECS = 180 * 24 * 3600
     6  CATALOG_EPOCHS = (MAX_LIFETIME_SECS + EPOCH_SECS - 1) // EPOCH_SECS
     7  SLOT_LIFETIME = MAX_LIFETIME_SECS + EPOCH_SECS
     8  
     9  
    10  def epoch(t: int) -> int:
    11      return t // EPOCH_SECS
```

Lines 1–15:

```text
     1  #!/usr/bin/env python3
     2  """Executable abstraction of v9 catalog epoch placement and purge-history liveness."""
     3  
     4  EPOCH_SECS = 7 * 24 * 3600
     5  MAX_LIFETIME_SECS = 180 * 24 * 3600
     6  CATALOG_EPOCHS = (MAX_LIFETIME_SECS + EPOCH_SECS - 1) // EPOCH_SECS
     7  SLOT_LIFETIME = MAX_LIFETIME_SECS + EPOCH_SECS
     8  
     9  
    10  def epoch(t: int) -> int:
    11      return t // EPOCH_SECS
    12  
    13  
    14  def scanned(now: int, target_epoch: int) -> bool:
    15      newest = epoch(now)
```

Lines 11–25:

```text
    11      return t // EPOCH_SECS
    12  
    13  
    14  def scanned(now: int, target_epoch: int) -> bool:
    15      newest = epoch(now)
    16      oldest = max(0, newest - CATALOG_EPOCHS)
    17      return oldest <= target_epoch <= newest
    18  
    19  
    20  def catalog_clock_case() -> None:
    21      server_now = 1_800_000_000
    22      future_skew = 30 * EPOCH_SECS
    23      client_created_at = server_now + future_skew
    24      target_epoch = epoch(client_created_at)
    25      slot_expires = server_now + SLOT_LIFETIME
```

## Relevant unchanged file: `docs/fubix-v8-policy-laundering-model.py`

Lines 19–33:

```text
    19  from hashlib import sha256
    20  import json
    21  
    22  RIGHTS = {
    23      "READ", "APPEND", "EDIT", "MERGE", "HIDE", "EXPIRY",
    24      "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
    25  }
    26  CONTROLLER = frozenset(RIGHTS)
    27  
    28  @dataclass(frozen=True)
    29  class Authority:
    30      grant: str
    31      key: str
    32      rights: frozenset[str]
    33      parent: str | None  # grant-hash; None means direct child of root in v8 authority_valid
```

## Relevant unchanged file: `docs/fubix-v4-nonce-confusion-model.py`

Lines 6–20:

```text
     6  
     7  * one NONCE table per storage shard;
     8  * table key = 16-byte request nonce only;
     9  * table value = Outcome + expiry only;
    10  * every mutation returns a cached outcome before validating the current request;
    11  * Store::purge consumes the current caller's locator, operation, targets,
    12    expected_generation, manifest, batch_index, and finalize fields after an
    13    Accepted replay;
    14  * Delete finalization checks only that the victim Head exists at the caller's
    15    expected generation.
    16  
    17  The corrected model binds a nonce to a canonical request commitment and replays
    18  only the exact prior command/response pair.
    19  """
    20  
```

Lines 74–88:

```text
    74              self.head_generations[request.locator] = 1
    75              outcome = Outcome(True, 1)
    76          self.nonces[request.nonce] = outcome
    77          return outcome
    78  
    79      def authorize_purge(self, request: Request) -> Outcome:
    80          # Concrete flaw: replay happens before operation/body/signature checks.
    81          cached = self.nonces.get(request.nonce)
    82          if cached is not None:
    83              return cached
    84          # The normal path is represented only to show that this forged request
    85          # would be rejected without the replay shortcut.
    86          valid = (
    87              request.operation in {"Purge", "Delete"}
    88              and request.signature_valid
```

Lines 82–96:

```text
    82          if cached is not None:
    83              return cached
    84          # The normal path is represented only to show that this forged request
    85          # would be rejected without the replay shortcut.
    86          valid = (
    87              request.operation in {"Purge", "Delete"}
    88              and request.signature_valid
    89              and request.locator in self.head_generations
    90              and self.head_generations[request.locator] == request.expected_generation
    91          )
    92          outcome = Outcome(valid, request.expected_generation if valid else 0)
    93          self.nonces[request.nonce] = outcome
    94          return outcome
    95  
    96      def purge(self, request: Request) -> Outcome:
```

## Relevant unchanged file: `docs/fubix-v8-checkpoint-fork-model.py`

Lines 1–13:

```text
     1  #!/usr/bin/env python3
     2  """Executable model of Fubix v8's higher-generation checkpoint bypass.
     3  
     4  Mirrors Shelf::verify_checkpoint():
     5    * absolute maximum must match;
     6    * lower generation rejected;
     7    * same generation requires exact manifest/policy;
     8    * higher generation is accepted without proving ancestry.
     9  
    10  The authorization chain can independently be valid back to the pinned genesis
    11  while omitting the locally checkpointed manifest.
    12  """
    13  from __future__ import annotations
```

Lines 26–40:

```text
    26      manifest_digest: str
    27      grant_state_hash: str
    28      absolute_max_expiry: int
    29  
    30  
    31  def verify_checkpoint_v8(current: Manifest, current_grants: str,
    32                           absolute_max_expiry: int, previous: Checkpoint) -> bool:
    33      if absolute_max_expiry != previous.absolute_max_expiry:
    34          return False
    35      if current.generation < previous.generation:
    36          return False
    37      if current.generation == previous.generation:
    38          return current.digest == previous.manifest_digest and current_grants == previous.grant_state_hash
    39      return True  # No ancestry check for a higher-generation Head.
    40  
```

Lines 79–93:

```text
    79  served = all_manifests["B11"]
    80  
    81  print("protocol-v8 higher-generation checkpoint bypass model")
    82  print(f"local checkpoint: generation {checkpoint.generation}, manifest {checkpoint.manifest_digest}")
    83  print(f"served alternate fork: generation {served.generation}, manifest {served.digest}")
    84  print(f"v8 checkpoint comparison accepts: {verify_checkpoint_v8(served, 'P-B11', 9999, checkpoint)}")
    85  print(f"alternate chain valid to pinned genesis: {valid_chain_to_pinned_genesis(served, all_manifests)}")
    86  print(f"alternate chain contains checkpointed manifest: {contains_checkpoint(served, all_manifests, checkpoint)}")
    87  print("history after the fork point silently excluded:", [f"A{i}" for i in range(6, 11)])
    88  print("revocation on observed branch bypassed by alternate fork: True")
    89  
    90  assert verify_checkpoint_v8(served, "P-B11", 9999, checkpoint)
    91  assert valid_chain_to_pinned_genesis(served, all_manifests)
    92  assert not contains_checkpoint(served, all_manifests, checkpoint)
    93  
```

## Relevant unchanged file: `formal/fubix-v10-executable-model.py`

Lines 96–110:

```text
    96      title: str
    97      tags: tuple[str, ...]
    98      absolute_max_expiry: int
    99  
   100  
   101  def merge_descriptor(local: Descriptor, recovered: Descriptor) -> Descriptor | None:
   102      if (
   103          local.checkpoint.generation == recovered.checkpoint.generation
   104          and local.checkpoint != recovered.checkpoint
   105      ):
   106          return None
   107      return Descriptor(
   108          authorities=local.authorities | recovered.authorities,
   109          checkpoint=max((local.checkpoint, recovered.checkpoint), key=lambda item: item.generation),
   110          title=local.title,
```

Lines 113–127:

```text
   113      )
   114  
   115  
   116  local = Descriptor(frozenset({"control"}), CHAIN[9], "local", ("private",), 2000)
   117  read_recovery = Descriptor(frozenset({"read"}), CHAIN[10], "remote", (), 2000)
   118  merged = merge_descriptor(local, read_recovery)
   119  catalog_non_downgrade = (
   120      merged is not None
   121      and merged.authorities == frozenset({"control", "read"})
   122      and merged.title == "local"
   123      and merged.tags == ("private",)
   124  )
   125  equal_generation_fork_rejected = (
   126      merge_descriptor(
   127          local,
```

Lines 121–135:

```text
   121      and merged.authorities == frozenset({"control", "read"})
   122      and merged.title == "local"
   123      and merged.tags == ("private",)
   124  )
   125  equal_generation_fork_rejected = (
   126      merge_descriptor(
   127          local,
   128          Descriptor(frozenset({"read"}), Checkpoint(10, "B10", "Q10"), "x", (), 2000),
   129      )
   130      is None
   131  )
   132  
   133  WEEK = 7 * 24 * 60 * 60
   134  MAX_LIFETIME = 180 * 24 * 60 * 60
   135  
```

## Relevant unchanged file: `formal/fubix-v5-executable-model.py`

Lines 1–11:

```text
     1  #!/usr/bin/env python3
     2  """Executable finite model for the v5 nonce, purge, cutover, and visibility invariants."""
     3  
     4  from __future__ import annotations
     5  
     6  from dataclasses import asdict, dataclass, replace
     7  from hashlib import sha256
     8  import json
     9  
    10  
    11  @dataclass(frozen=True)
```

Lines 24–38:

```text
    24      expected_manifest: str | None
    25      kind: str
    26      payload: str
    27      authorities: tuple[str, ...]
    28      targets: tuple[str, ...]
    29      purge_manifest: str
    30      batch: int
    31      finalize: bool
    32      signature: str
    33  
    34      def commitment(self) -> str:
    35          encoded = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
    36          return sha256(("fubix/idempotency-v5\0" + encoded).encode()).hexdigest()
    37  
    38  
```

Lines 41–55:

```text
    41          self.shards = shards
    42          self.claims: list[dict[str, str]] = [dict() for _ in range(shards)]
    43          self.outcomes: list[dict[tuple[str, str, str], bool]] = [
    44              dict() for _ in range(shards)
    45          ]
    46          self.purge_records: dict[str, Command] = {}
    47          self.deleted: set[str] = set()
    48  
    49      def shard(self, locator: str) -> int:
    50          return int(locator[:2], 16) & (self.shards - 1)
    51  
    52      def authorize(self, command: Command, signature_valid: bool) -> bool:
    53          shard = self.shard(command.locator)
    54          digest = command.commitment()
    55          prior = self.claims[shard].get(command.nonce)
```

## Relevant unchanged file: `scripts/verify-trusted-release.py`

Lines 56–70:

```text
    56      destination = root.joinpath(*PurePosixPath(relative).parts)
    57      destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    58      with destination.open("xb") as handle:
    59          handle.write(payload)
    60          handle.flush()
    61          os.fsync(handle.fileno())
    62      destination.chmod(0o400)
    63      return destination
    64  
    65  
    66  if len(sys.argv) != 4:
    67      fail("usage: verify-trusted-release.py DIST TRUST_POLICY.json MONOTONIC_STATE.json")
    68  
    69  script_dir = Path(__file__).resolve().parent
    70  dist = Path(sys.argv[1]).resolve()
```

Lines 208–222:

```text
   208              mode="w", encoding="ascii", dir=state_path.parent, delete=False
   209          ) as handle:
   210              json.dump(next_state, handle, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
   211              handle.write("\n")
   212              handle.flush()
   213              os.fsync(handle.fileno())
   214              temporary = Path(handle.name)
   215          os.replace(temporary, state_path)
   216          directory_fd = os.open(state_path.parent, os.O_RDONLY | os.O_DIRECTORY)
   217          try:
   218              os.fsync(directory_fd)
   219          finally:
   220              os.close(directory_fd)
   221          print(f"trusted release accepted with {valid}-of-{len(keys)} valid signatures")
   222  finally:
```

Lines 213–223:

```text
   213              os.fsync(handle.fileno())
   214              temporary = Path(handle.name)
   215          os.replace(temporary, state_path)
   216          directory_fd = os.open(state_path.parent, os.O_RDONLY | os.O_DIRECTORY)
   217          try:
   218              os.fsync(directory_fd)
   219          finally:
   220              os.close(directory_fd)
   221          print(f"trusted release accepted with {valid}-of-{len(keys)} valid signatures")
   222  finally:
   223      os.close(dist_fd)
```

## Relevant unchanged file: `crates/fubix-cli/src/main.rs`

Lines 9–23:

```text
     9  //! *any* fubix interface, not only a graphical one:
    10  //!
    11  //! * the Recovery Key appears behind an unskippable loss-is-permanent gate;
    12  //! * `share` distinguishes a link that carries the key from one that does not,
    13  //!   and states the residual risk at the moment of copying;
    14  //! * `hide` and `purge` are separate commands with different consequences, and
    15  //!   each says what it does not do;
    16  //! * removal is `remove`, described as removal *from the service*, never as an
    17  //!   unqualified delete;
    18  //! * `status` is always available and never reduces to one word.
    19  
    20  #![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
    21  
    22  mod app;
    23  mod envelope;
```

Lines 150–164:

```text
   150          link: String,
   151          /// The new lifetime from now, such as `7d`.
   152          ttl: String,
   153      },
   154      /// Remove revision ciphertext from the service, keeping the Drop.
   155      Purge {
   156          /// A fubix link carrying purge authority.
   157          link: String,
   158          /// Confirm; this cannot be undone.
   159          #[arg(long)]
   160          yes: bool,
   161      },
   162      /// Remove a Drop and its history from the service.
   163      Remove {
   164          /// A fubix link carrying delete authority.
```

Lines 151–165:

```text
   151          /// The new lifetime from now, such as `7d`.
   152          ttl: String,
   153      },
   154      /// Remove revision ciphertext from the service, keeping the Drop.
   155      Purge {
   156          /// A fubix link carrying purge authority.
   157          link: String,
   158          /// Confirm; this cannot be undone.
   159          #[arg(long)]
   160          yes: bool,
   161      },
   162      /// Remove a Drop and its history from the service.
   163      Remove {
   164          /// A fubix link carrying delete authority.
   165          link: String,
```

## Relevant unchanged file: `crates/fubix-cli/src/render.rs`

Lines 5–19:

```text
     5  //!
     6  //! * the Recovery Key is shown behind a loss-is-permanent gate that is not
     7  //!   skippable;
     8  //! * the share output distinguishes a link that carries the key from one that
     9  //!   does not, and states the residual risk at the moment of copying;
    10  //! * hide and purge are visibly different actions with different consequences;
    11  //! * "delete from the service" is never rendered as "delete";
    12  //! * the security-state panel is always available and never reduced to one word.
    13  
    14  use core::fmt::Write as _;
    15  
    16  use fubix_client::status::SecurityState;
    17  use fubix_client::{RevisionView, Shelf};
    18  use fubix_proto::capability::Capability;
    19  use fubix_proto::keys::RecoveryKey;
```

## Relevant unchanged file: `crates/fubix-cli/src/app.rs`

Lines 5–19:

```text
     5  use std::{fmt, ops};
     6  
     7  use fubix_client::shelf::Shelf;
     8  use fubix_client::transport::{HttpConfig, HttpTransport, Transport};
     9  use fubix_client::{
    10      ClientError, FileMutationJournal, LocalStore, MutationJournal, MutationPhase, ShelfProfile,
    11  };
    12  use fubix_proto::capability::Capability;
    13  use fubix_proto::ids::DropScope;
    14  use fubix_proto::keys::{PersistenceLevel, PersonaKeys, RecoveryKey, RootKeys};
    15  use fubix_proto::time::Timestamp;
    16  use zeroize::Zeroizing;
    17  
    18  use crate::error::{CliError, Result};
    19  use crate::keyfile;
```

Lines 121–135:

```text
   121          }
   122          LocalStore::open(&self.state_path, key).map_err(CliError::from)
   123      }
   124  
   125      /// Journal installed on every mutating Drop before it can issue CAS.
   126      pub(crate) fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>> {
   127          if self.profile == ShelfProfile::Ephemeral {
   128              return Err(CliError::Usage(
   129                  "protocol v10 requires durable local state before mutation; initialise a Recovery Key first"
   130                      .into(),
   131              ));
   132          }
   133          let roots = self.roots()?;
   134          let key = PersistenceLevel::RootEnabled.state_key(&roots.device_root);
   135          Ok(Arc::new(FileMutationJournal::new(
```

Lines 130–144:

```text
   130                      .into(),
   131              ));
   132          }
   133          let roots = self.roots()?;
   134          let key = PersistenceLevel::RootEnabled.state_key(&roots.device_root);
   135          Ok(Arc::new(FileMutationJournal::new(
   136              self.state_path.clone(),
   137              key,
   138              self.profile,
   139              Some(roots),
   140          )))
   141      }
   142  
   143      /// Loads the Shelf, creating an empty one if none is stored.
   144      ///
```

## Relevant unchanged file: `crates/fubix-cli/src/keyfile.rs`

Lines 309–323:

```text
   309                  .mode(0o600)
   310                  .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
   311          }
   312          let mut file = options.open(&temporary)?;
   313          file.write_all(bytes)?;
   314          file.sync_all()?;
   315          drop(file);
   316          std::fs::rename(&temporary, path)?;
   317          #[cfg(unix)]
   318          std::fs::File::open(parent)?.sync_all()?;
   319          Ok(())
   320      })();
   321      if result.is_err() {
   322          let _ = std::fs::remove_file(&temporary);
   323      }
```

Lines 311–325:

```text
   311          }
   312          let mut file = options.open(&temporary)?;
   313          file.write_all(bytes)?;
   314          file.sync_all()?;
   315          drop(file);
   316          std::fs::rename(&temporary, path)?;
   317          #[cfg(unix)]
   318          std::fs::File::open(parent)?.sync_all()?;
   319          Ok(())
   320      })();
   321      if result.is_err() {
   322          let _ = std::fs::remove_file(&temporary);
   323      }
   324      result
   325  }
```

Lines 313–327:

```text
   313          file.write_all(bytes)?;
   314          file.sync_all()?;
   315          drop(file);
   316          std::fs::rename(&temporary, path)?;
   317          #[cfg(unix)]
   318          std::fs::File::open(parent)?.sync_all()?;
   319          Ok(())
   320      })();
   321      if result.is_err() {
   322          let _ = std::fs::remove_file(&temporary);
   323      }
   324      result
   325  }
   326  
   327  #[cfg(test)]
```

## Relevant unchanged file: `crates/fubix-proto/src/capability.rs`

Lines 195–209:

```text
   195  pub enum Tier {
   196      /// Decrypt only.
   197      Read,
   198      /// Decrypt, and append or select revisions.
   199      Edit,
   200      /// Management authority over grants, rotation, expiry, visibility, and purge.
   201      Control,
   202  }
   203  
   204  impl Tier {
   205      /// The tier implied by a rights bitmap.
   206      pub const fn of(rights: Rights) -> Self {
   207          if rights.intersects(Rights::CONTROLLER.difference(Rights::EDITOR)) {
   208              Self::Control
   209          } else if rights.intersects(Rights::MUTATING) {
```

## Relevant unchanged file: `crates/fubix-proto/src/wire.rs`

Lines 12–26:

```text
    12  //!
    13  //! ```text
    14  //! POST /v10/object/fetch
    15  //! POST /v10/object/create
    16  //! POST /v10/object/cas
    17  //! POST /v10/object/purge
    18  //! POST /v10/quota/redeem
    19  //! ```
    20  //!
    21  //! This reduces accidental retention. It does not hide anything from the running
    22  //! service, and the deployment guidance that accompanies it — disable request-body
    23  //! logging — is part of the control, not an optional extra.
    24  //!
    25  //! # Signed requests, not bearer capabilities
    26  //!
```

Lines 69–83:

```text
    69  pub const MAX_FRAME: usize = padding::MAX_PAYLOAD;
    70  
    71  /// Largest number of authorities registered against one object.
    72  pub const MAX_AUTHORITIES: usize = 256;
    73  
    74  /// Largest number of locators one purge request may name.
    75  pub const MAX_PURGE_TARGETS: usize = 256;
    76  /// Largest number of chunks one purge operation may register.
    77  pub const MAX_PURGE_BATCHES: u32 = 256;
    78  /// Largest complete target set one purge operation may register.
    79  pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
    80  
    81  /// The endpoint paths of §16.1.
    82  pub mod endpoint {
    83      /// Retrieve an object by locator.
```

Lines 70–84:

```text
    70  
    71  /// Largest number of authorities registered against one object.
    72  pub const MAX_AUTHORITIES: usize = 256;
    73  
    74  /// Largest number of locators one purge request may name.
    75  pub const MAX_PURGE_TARGETS: usize = 256;
    76  /// Largest number of chunks one purge operation may register.
    77  pub const MAX_PURGE_BATCHES: u32 = 256;
    78  /// Largest complete target set one purge operation may register.
    79  pub const MAX_PURGE_TOTAL_TARGETS: u32 = 65_536;
    80  
    81  /// The endpoint paths of §16.1.
    82  pub mod endpoint {
    83      /// Retrieve an object by locator.
    84      pub const FETCH: &str = "/v10/object/fetch";
```

## Relevant unchanged file: `crates/fubix-proto/src/labels.rs`

Lines 155–169:

```text
   155  pub const GRANT_STATE: &[u8] = b"fubix/grant-state-v10";
   156  /// Commitment to the service's canonical authority list.
   157  pub const AUTHORITY_SET: &[u8] = b"fubix/authority-set-v10";
   158  /// Hash of a padded request or response body.
   159  pub const BODY_HASH: &[u8] = b"fubix/body-hash-v10";
   160  /// Commitment to the complete target set of a multi-part purge.
   161  pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v10";
   162  /// Exact command binding for durable idempotency records.
   163  pub const IDEMPOTENCY: &[u8] = b"fubix/idempotency-v10";
   164  /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
   165  pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
   166  /// Hash of the encrypted Head generation cell.
   167  pub const HEAD_GENERATION: &[u8] = b"fubix/head-generation-v10";
   168  /// Hash of the revision-selection logical Head cell.
   169  pub const HEAD_SELECTION: &[u8] = b"fubix/head-selection-v10";
```

Lines 156–170:

```text
   156  /// Commitment to the service's canonical authority list.
   157  pub const AUTHORITY_SET: &[u8] = b"fubix/authority-set-v10";
   158  /// Hash of a padded request or response body.
   159  pub const BODY_HASH: &[u8] = b"fubix/body-hash-v10";
   160  /// Commitment to the complete target set of a multi-part purge.
   161  pub const PURGE_TARGET_SET: &[u8] = b"fubix/purge-target-set-v10";
   162  /// Exact command binding for durable idempotency records.
   163  pub const IDEMPOTENCY: &[u8] = b"fubix/idempotency-v10";
   164  /// Hash of a complete authenticated Head plaintext for local rollback checkpoints.
   165  pub const HEAD_CHECKPOINT: &[u8] = b"fubix/head-checkpoint-v10";
   166  /// Hash of the encrypted Head generation cell.
   167  pub const HEAD_GENERATION: &[u8] = b"fubix/head-generation-v10";
   168  /// Hash of the revision-selection logical Head cell.
   169  pub const HEAD_SELECTION: &[u8] = b"fubix/head-selection-v10";
   170  /// Hash of the visibility logical Head cell.
```

Lines 274–288:

```text
   274          super::GRANT_OFFER_HASH,
   275          super::GRANT_HASH,
   276          super::GRANT_STATE,
   277          super::AUTHORITY_SET,
   278          super::BODY_HASH,
   279          super::PURGE_TARGET_SET,
   280          super::IDEMPOTENCY,
   281          super::HEAD_CHECKPOINT,
   282          super::HEAD_GENERATION,
   283          super::HEAD_SELECTION,
   284          super::HEAD_VISIBILITY,
   285          super::HEAD_GRANTS,
   286          super::HEAD_WITNESS,
   287          super::HEAD_IMMUTABLE,
   288          super::HEAD_EPOCH,
```

## Relevant unchanged file: `crates/fubix-proto/src/rights.rs`

Lines 59–73:

```text
    59      /// Revoke subordinate Grants.
    60      REVOKE = 7, "revoke";
    61      /// Rotate content or authorization epochs.
    62      ROTATE = 8, "rotate";
    63      /// Request removal of selected ciphertext.
    64      PURGE = 9, "purge";
    65      /// Delete the entire Drop from the active service.
    66      DELETE = 10, "delete";
    67  }
    68  
    69  impl Rights {
    70      /// The empty set.
    71      pub const NONE: Self = Self(0);
    72  
    73      /// Read-only authority: the Read capability tier of §10.1.
```

Lines 93–107:

```text
    93              | Self::HIDE.0
    94              | Self::EXPIRY.0
    95              | Self::DELEGATE.0
    96              | Self::REVOKE.0
    97              | Self::ROTATE.0
    98              | Self::PURGE.0
    99              | Self::DELETE.0,
   100      );
   101  
   102      /// Constructs a set from raw bits, rejecting unknown bits.
   103      pub const fn from_bits(bits: u32) -> Option<Self> {
   104          if bits & !Self::ALL.0 == 0 {
   105              Some(Self(bits))
   106          } else {
   107              None
```

## Relevant unchanged file: `crates/fubix-proto/src/objects/visibility.rs`

Lines 16–30:

```text
    16  //!
    17  //! * **Hide** — ordinary interfaces omit the revision. The ciphertext remains, and
    18  //!   anyone with the key and a patched client still reads it. Cosmetic.
    19  //! * **Future-key redaction** — later Grants do not receive prior epoch keys.
    20  //!   Effective against *new* recipients only.
    21  //! * **Purge** — the server removes the ciphertext from active storage. Effective
    22  //!   against anyone who has not already fetched it.
    23  //!
    24  //! None of the three retracts what a reader already holds.
    25  
    26  use core::fmt;
    27  
    28  use crate::codec::{self, Decode, Encode, Reader, Writer};
    29  use subtle::ConstantTimeEq as _;
    30  
```

## Relevant unchanged file: `crates/fubix-proto/src/objects/catalog.rs`

Lines 59–73:

```text
    59  pub const MAX_TAGS: usize = 16;
    60  /// Largest tag length, in bytes.
    61  pub const MAX_TAG_LEN: usize = 64;
    62  
    63  /// The number of live recovery epochs: `ceil(MAX_LIFETIME / EPOCH)`.
    64  pub const fn catalog_epochs() -> u64 {
    65      MAX_LIFETIME_SECS.div_ceil(EPOCH_SECS)
    66  }
    67  
    68  /// The address of one catalog slot.
    69  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    70  pub struct SlotAddress {
    71      /// Absolute epoch number: whole weeks since the Unix epoch.
    72      ///
    73      /// Absolute rather than relative to any user-specific origin, so two Shelves
```

Lines 129–143:

```text
   129      ///
   130      /// The scan covers the live epoch window: a Drop older than the maximum
   131      /// lifetime cannot still exist, so its epoch need not be probed.
   132      pub fn recovery_scan(now: Timestamp) -> impl Iterator<Item = Self> {
   133          let newest = Self::epoch_of(now);
   134          let oldest = newest.saturating_sub(catalog_epochs());
   135          (oldest..=newest)
   136              .flat_map(|epoch| (0..SLOTS_PER_EPOCH).map(move |index| Self { epoch, index }))
   137      }
   138  
   139      /// The number of lookups one full recovery scan performs.
   140      pub const fn scan_size() -> u64 {
   141          (catalog_epochs() + 1) * SLOTS_PER_EPOCH as u64
   142      }
   143  }
```

Lines 136–150:

```text
   136              .flat_map(|epoch| (0..SLOTS_PER_EPOCH).map(move |index| Self { epoch, index }))
   137      }
   138  
   139      /// The number of lookups one full recovery scan performs.
   140      pub const fn scan_size() -> u64 {
   141          (catalog_epochs() + 1) * SLOTS_PER_EPOCH as u64
   142      }
   143  }
   144  
   145  /// What authority the Shelf holds over a Drop.
   146  ///
   147  /// §6.2.30 records the failure this replaces: requiring a mutation capability to
   148  /// save a Drop to the Shelf meant a recipient holding a valid read capability
   149  /// could not record it at all. A descriptor stores whatever authority the user
   150  /// actually has, and read-only entries are first-class.
```

## Relevant unchanged file: `crates/fubix-proto/src/objects/mod.rs`

Lines 45–59:

```text
    45      AuthorizationIntent, AuthorizationRef, AuthorizedOperation, HeadAuthorization,
    46      PolicyTransitionEvidence, authorities_well_formed, policy_transition_valid,
    47  };
    48  pub use catalog::{
    49      CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness, SlotAddress,
    50      catalog_epochs,
    51  };
    52  pub use document::{Document, DocumentError, DocumentFile, DocumentPatch, MediaKind};
    53  pub use grant::{
    54      Grant, GrantAcceptance, GrantAuthorityPolicy, GrantError, GrantOffer, GrantQuota, GrantRecord,
    55      Invitation, TargetScope, WrappedCapabilities,
    56  };
    57  pub use head::{
    58      EpochCutover, HeadManifest, HeadState, PriorHistoryPolicy, VisibilityMark, WitnessCheckpoint,
    59  };
```

## Relevant unchanged file: `crates/fubix-store/tests/invariants.rs`

Lines 23–37:

```text
    23  };
    24  use fubix_proto::rights::Rights;
    25  use fubix_proto::suite::Version;
    26  use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    27  use fubix_proto::wire::{
    28      Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
    29      body_hash, purge_target_set_hash,
    30  };
    31  use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
    32  
    33  /// A fixed, hour-aligned "now" so that coarsening is exact in assertions.
    34  const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);
    35  
    36  fn at(offset: Duration) -> Timestamp {
    37      T0.saturating_add(offset)
```

Lines 24–38:

```text
    24  use fubix_proto::rights::Rights;
    25  use fubix_proto::suite::Version;
    26  use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    27  use fubix_proto::wire::{
    28      Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
    29      body_hash, purge_target_set_hash,
    30  };
    31  use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
    32  
    33  /// A fixed, hour-aligned "now" so that coarsening is exact in assertions.
    34  const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);
    35  
    36  fn at(offset: Duration) -> Timestamp {
    37      T0.saturating_add(offset)
    38  }
```

Lines 26–40:

```text
    26  use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    27  use fubix_proto::wire::{
    28      Operation, PurgeManifest, RejectionCode, RequestContext, ServerAuthority, SignedRequest,
    29      body_hash, purge_target_set_hash,
    30  };
    31  use fubix_store::{CasCommand, CreateCommand, Outcome, PurgeCommand, Store, StoreConfig};
    32  
    33  /// A fixed, hour-aligned "now" so that coarsening is exact in assertions.
    34  const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);
    35  
    36  fn at(offset: Duration) -> Timestamp {
    37      T0.saturating_add(offset)
    38  }
    39  
    40  fn key(byte: u8) -> SigningKey {
```

## Relevant unchanged file: `crates/fubix-store/src/engine.rs`

Lines 43–57:

```text
    43      TransitionKind,
    44  };
    45  use fubix_proto::rights::Rights;
    46  use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    47  use fubix_proto::wire::{
    48      Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
    49      body_hash, purge_target_set_hash,
    50  };
    51  use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
    52  
    53  use crate::command::{
    54      CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
    55  };
    56  use crate::error::{Result, StoreError};
    57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
```

Lines 44–58:

```text
    44  };
    45  use fubix_proto::rights::Rights;
    46  use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    47  use fubix_proto::wire::{
    48      Operation, PurgeManifest, RejectionCode, ServerAuthority, SignedRequest, authority_set_hash,
    49      body_hash, purge_target_set_hash,
    50  };
    51  use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
    52  
    53  use crate::command::{
    54      CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
    55  };
    56  use crate::error::{Result, StoreError};
    57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
    58  
```

Lines 49–63:

```text
    49      body_hash, purge_target_set_hash,
    50  };
    51  use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
    52  
    53  use crate::command::{
    54      CasCommand, CreateCommand, IdempotencyBinding, IdempotencyNamespace, PurgeCommand,
    55  };
    56  use crate::error::{Result, StoreError};
    57  use crate::record::{Burial, NonceClaim, NonceRecord, ObjectRecord, Outcome, Tombstone};
    58  
    59  /// Trusted result of linearizing a child create against its live Head anchor.
    60  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    61  enum ChildPersistence {
    62      Pending = 1,
    63      Persisted = 2,
```

## Relevant unchanged file: `crates/fubix-store/src/command.rs`

Lines 8–22:

```text
     8  use fubix_proto::codec::{Encode as _, Writer};
     9  use fubix_proto::crypto::{Digest, hash};
    10  use fubix_proto::ids::{Locator, RequestNonce};
    11  use fubix_proto::objects::ObjectKind;
    12  use fubix_proto::time::Timestamp;
    13  use fubix_proto::wire::{PurgeManifest, ServerAuthority, SignedRequest};
    14  
    15  /// A mutation phase with its own idempotent effect.
    16  ///
    17  /// Child authorization and persistence are deliberately separate: an accepted
    18  /// authorization record can never be interpreted as proof that the ciphertext
    19  /// was persisted, even when both phases happen on the same shard.
    20  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    21  pub(crate) enum IdempotencyNamespace {
    22      Create = 1,
```

Lines 21–35:

```text
    21  pub(crate) enum IdempotencyNamespace {
    22      Create = 1,
    23      ChildAuthorize = 2,
    24      ChildPersist = 3,
    25      CompareAndSwap = 4,
    26      PurgeAuthorize = 5,
    27  }
    28  
    29  impl IdempotencyNamespace {
    30      pub(crate) const fn code(self) -> u8 {
    31          self as u8
    32      }
    33  
    34      pub(crate) const fn from_code(code: u8) -> Option<Self> {
    35          match code {
```

Lines 35–49:

```text
    35          match code {
    36              1 => Some(Self::Create),
    37              2 => Some(Self::ChildAuthorize),
    38              3 => Some(Self::ChildPersist),
    39              4 => Some(Self::CompareAndSwap),
    40              5 => Some(Self::PurgeAuthorize),
    41              _ => None,
    42          }
    43      }
    44  }
    45  
    46  /// Exact external command identity persisted beside every cached response.
    47  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    48  pub(crate) struct IdempotencyBinding {
    49      pub(crate) namespace: IdempotencyNamespace,
```

## Relevant unchanged file: `crates/fubix-store/src/store.rs`

Lines 11–25:

```text
    11  use fubix_proto::ids::Locator;
    12  use fubix_proto::objects::SealedObject;
    13  use fubix_proto::time::Timestamp;
    14  use fubix_proto::wire::StoredObject;
    15  
    16  use crate::command::{CasCommand, CreateCommand, PurgeCommand};
    17  use crate::engine::{CollectReport, ConsistencyReport, InvitationClaim};
    18  use crate::error::{Result, StoreError};
    19  use crate::record::{Burial, ObjectRecord, Outcome};
    20  use crate::shard::{Counters, Shard, ShardConfig};
    21  use redb::ReadableDatabase as _;
    22  
    23  /// Default number of shards.
    24  ///
    25  /// Locators are uniformly random, so the distribution is even without tuning;
```

Lines 47–61:

```text
    47      pub max_batch: usize,
    48      /// Depth of each shard's write queue.
    49      pub queue_depth: usize,
    50      /// Page cache per shard, in bytes.
    51      pub cache_bytes: usize,
    52      /// Whether each commit is fsynced.
    53      ///
    54      /// `true` in every deployment. `false` exists for tests, where the property
    55      /// under test is the state machine rather than the disk.
    56      pub durable: bool,
    57      /// Whether to repair cross-table inconsistencies at startup.
    58      pub repair_on_open: bool,
    59  }
    60  
    61  impl StoreConfig {
```

Lines 350–364:

```text
   350          self.shard(command.shard_key())
   351              .compare_and_swap(command)
   352              .await
   353      }
   354  
   355      /// Purges or deletes objects.
   356      ///
   357      /// Authorization is first committed against the current, generation-bound
   358      /// Head on its own shard. Only an accepted request is then dispatched as an
   359      /// internal target-removal job, and every target must carry that exact stable
   360      /// control anchor. Any unaccounted target fails the request; partial success
   361      /// is never reported as complete, and tombstones make retries idempotent.
   362      pub async fn purge(&self, command: PurgeCommand) -> Result<Outcome> {
   363          let primary_index = self.shard_index(command.shard_key());
   364          let Some(primary) = self.shards.get(primary_index) else {
```

## Relevant unchanged file: `crates/fubix-store/src/record.rs`

Lines 177–191:

```text
   177      pub absolute_max_expiry: Timestamp,
   178      /// When the object ceased to be available.
   179      pub buried_at: Timestamp,
   180      /// Why it ceased to be available.
   181      pub cause: Burial,
   182      /// The former object's management anchor, retained for idempotent purge accounting.
   183      pub control_anchor: Option<fubix_proto::ids::Locator>,
   184  }
   185  
   186  /// Why an object was removed.
   187  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   188  pub enum Burial {
   189      /// Its expiry passed and the collector reclaimed it.
   190      Expired = 1,
   191      /// An authorized holder purged its ciphertext.
```

Lines 186–200:

```text
   186  /// Why an object was removed.
   187  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   188  pub enum Burial {
   189      /// Its expiry passed and the collector reclaimed it.
   190      Expired = 1,
   191      /// An authorized holder purged its ciphertext.
   192      Purged = 2,
   193      /// An authorized holder deleted it.
   194      Deleted = 3,
   195      /// Consistency repair found metadata whose payload was missing.
   196      Corrupt = 4,
   197  }
   198  
   199  impl Burial {
   200      const fn code(self) -> u64 {
```

Lines 187–201:

```text
   187  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   188  pub enum Burial {
   189      /// Its expiry passed and the collector reclaimed it.
   190      Expired = 1,
   191      /// An authorized holder purged its ciphertext.
   192      Purged = 2,
   193      /// An authorized holder deleted it.
   194      Deleted = 3,
   195      /// Consistency repair found metadata whose payload was missing.
   196      Corrupt = 4,
   197  }
   198  
   199  impl Burial {
   200      const fn code(self) -> u64 {
   201          self as u64
```

## Relevant unchanged file: `crates/fubix-store/src/lib.rs`

Lines 27–41:

```text
    27  //!
    28  //! ## Shape
    29  //!
    30  //! ```text
    31  //! Store  ── shard(locator) ─▶ Shard ── queue ─▶ writer thread ─▶ one redb txn
    32  //!   │                           │                                 one fsync
    33  //!   └── fetch ─────────────────▶└─ read txn on a blocking thread   many readers
    34  //! ```
    35  //!
    36  //! Mutations are batched into one durable commit per shard; reads never touch the
    37  //! writer. Replies are released only after the commit succeeds, so `Accepted`
    38  //! means "on disk", which is what the client's crash-recovery journal depends on.
    39  
    40  #![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
    41  
```

Lines 44–57:

```text
    44  pub mod error;
    45  pub mod record;
    46  mod shard;
    47  mod store;
    48  
    49  pub use command::{CasCommand, CreateCommand, PurgeCommand};
    50  pub use engine::{CollectReport, ConsistencyReport, NONCE_RETENTION};
    51  pub use error::{Result, StoreError};
    52  pub use record::{Burial, ObjectRecord, Outcome, Tombstone};
    53  pub use shard::Counters;
    54  pub use store::{
    55      DEFAULT_CACHE_BYTES, DEFAULT_MAX_BATCH, DEFAULT_QUEUE_DEPTH, DEFAULT_SHARDS, FetchedObject,
    56      Stats, Store, StoreConfig,
    57  };
```

## Relevant unchanged file: `crates/fubix-store/src/shard.rs`

Lines 8–22:

```text
     8  //! shape of that failure in the reviewed prototype: one process-wide mutex around
     9  //! reads, writes, deletes, and collection, so unrelated Drops queued behind each
    10  //! other and collection latency became API latency.
    11  //!
    12  //! Instead, each shard owns a dedicated OS thread that drains its queue and
    13  //! applies **a batch of mutations inside one transaction, with one fsync**. This
    14  //! is strictly better than a lock on three axes:
    15  //!
    16  //! * *Throughput.* The durable commit is the expensive part, and its cost is
    17  //!   amortised across everything that arrived while the previous commit was in
    18  //!   flight. Under load the batch grows on its own, so the system gets more
    19  //!   efficient exactly when it needs to.
    20  //! * *Latency isolation.* Collection is a queued job like any other, bounded by a
    21  //!   budget, so it cannot monopolise the writer.
    22  //! * *Async hygiene.* No async task ever blocks on a lock or on disk; it awaits a
```

Lines 37–51:

```text
    37  
    38  use fubix_proto::time::Timestamp;
    39  use redb::{Database, Durability};
    40  use tokio::sync::{mpsc, oneshot};
    41  
    42  use crate::command::{CasCommand, CreateCommand, PurgeCommand};
    43  use crate::engine::{
    44      self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
    45      PurgeExecution,
    46  };
    47  use crate::error::{Result, StoreError};
    48  use crate::record::{Burial, Outcome};
    49  
    50  /// Counters exposed for operational visibility.
    51  ///
```

Lines 39–53:

```text
    39  use redb::{Database, Durability};
    40  use tokio::sync::{mpsc, oneshot};
    41  
    42  use crate::command::{CasCommand, CreateCommand, PurgeCommand};
    43  use crate::engine::{
    44      self, AuthorizedPurge, ChildPermit, CollectReport, ConsistencyReport, InvitationClaim,
    45      PurgeExecution,
    46  };
    47  use crate::error::{Result, StoreError};
    48  use crate::record::{Burial, Outcome};
    49  
    50  /// Counters exposed for operational visibility.
    51  ///
    52  /// §16.4 forbids dynamic labels containing locators in metrics or traces, so
    53  /// every counter here is a plain scalar. There is deliberately no per-object,
```

## Relevant unchanged file: `crates/fubix-client/tests/protocol.rs`

Lines 624–638:

```text
   624      // an authority the service recognises, so the write is refused.
   625      assert!(editor.edit(&document("two")).await.is_err());
   626  
   627      // Once the owner installs it, the delegate edits.
   628      let mut owner = owner;
   629      owner.install_grant(&grant).await.unwrap();
   630      editor.refresh().await.unwrap();
   631      editor.edit(&document("two")).await.unwrap();
   632  
   633      owner.refresh().await.unwrap();
   634      assert_eq!(owner.document().unwrap(), document("two"));
   635      // The edit is attributed to the delegate's Persona, not the owner's.
   636      let latest = owner.history().into_iter().next_back().unwrap();
   637      assert_eq!(latest.revision.body.persona, delegate_persona.public());
   638      assert!(latest.attested);
```

Lines 698–712:

```text
   698          assert_eq!(
   699              grant.acceptance.delegate_persona.is_some(),
   700              mode == AttributionMode::Audit
   701          );
   702  
   703          owner.install_grant(&grant).await.unwrap();
   704          let mut editor = Drop::open(&harness.session, capability, delegate_persona)
   705              .await
   706              .unwrap();
   707          editor.edit(&document("two")).await.unwrap();
   708          owner.refresh().await.unwrap();
   709          let latest = owner.history().into_iter().next_back().unwrap();
   710          assert_eq!(latest.attribution, mode);
   711          assert!(latest.attested);
   712          assert_eq!(owner.document().unwrap(), document("two"));
```

Lines 763–777:

```text
   763              Rights::CONTROLLER,
   764              T0,
   765              &persona,
   766          )
   767          .unwrap();
   768      first.install_grant(&first_grant).await.unwrap();
   769  
   770      let (second_offer, second_signature) = second
   771          .offer_grant(
   772              &delegate.invitation,
   773              &terms,
   774              fubix_proto::ids::GrantId::from_bytes([0x74; 16]),
   775          )
   776          .unwrap();
   777      let (second_grant, _) = delegate
```

## Relevant unchanged file: `crates/fubix-client/src/local.rs`

Lines 37–51:

```text
    37  use fubix_proto::keys::RootKeys;
    38  use fubix_proto::time::Timestamp;
    39  use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};
    40  
    41  use crate::error::{ClientError, Result};
    42  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    43  use crate::shelf::{Shelf, ShelfProfile};
    44  
    45  /// Encrypted client state, keyed by a short name.
    46  const STATE: TableDefinition<'static, &str, &[u8]> = TableDefinition::new("state");
    47  /// Journal entries, keyed by operation identifier.
    48  const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
    49  /// Exact expected successors, keyed by their signed request nonce.
    50  const MUTATIONS: TableDefinition<'static, &[u8; 16], &[u8]> =
    51      TableDefinition::new("pending_mutations");
```

Lines 176–190:

```text
   176  /// Re-openable native mutation journal used by a [`crate::Drop`].
   177  ///
   178  /// It retains no open database handle, so ordinary CLI Shelf operations can use
   179  /// the same file between callbacks without lock-order surprises.
   180  #[derive(Debug, Clone)]
   181  pub struct FileMutationJournal {
   182      path: PathBuf,
   183      key: SymmetricKey,
   184      profile: ShelfProfile,
   185      roots: Option<RootKeys>,
   186  }
   187  
   188  impl FileMutationJournal {
   189      /// Describes the encrypted local state that must be updated around CAS.
   190      pub fn new(
```

Lines 183–197:

```text
   183      key: SymmetricKey,
   184      profile: ShelfProfile,
   185      roots: Option<RootKeys>,
   186  }
   187  
   188  impl FileMutationJournal {
   189      /// Describes the encrypted local state that must be updated around CAS.
   190      pub fn new(
   191          path: PathBuf,
   192          key: SymmetricKey,
   193          profile: ShelfProfile,
   194          roots: Option<RootKeys>,
   195      ) -> Self {
   196          Self {
   197              path,
```

## Relevant unchanged file: `crates/fubix-client/src/session.rs`

Lines 17–31:

```text
    17  use fubix_proto::ids::{GrantId, Locator, RequestNonce};
    18  use fubix_proto::objects::{ObjectKind, SealedObject};
    19  use fubix_proto::suite::PROTOCOL_VERSION;
    20  use fubix_proto::time::Timestamp;
    21  use fubix_proto::wire::{
    22      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
    23      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
    24      ResponseKind, ServerAuthority, StoredObject, authority_set_hash, body_hash, endpoint,
    25      purge_body, purge_target_set_hash,
    26  };
    27  
    28  use crate::error::{ClientError, Result};
    29  use crate::transport::{NetworkProfile, Transport, call, exchange};
    30  
    31  /// Where the client's notion of "now" comes from.
```

Lines 18–32:

```text
    18  use fubix_proto::objects::{ObjectKind, SealedObject};
    19  use fubix_proto::suite::PROTOCOL_VERSION;
    20  use fubix_proto::time::Timestamp;
    21  use fubix_proto::wire::{
    22      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
    23      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
    24      ResponseKind, ServerAuthority, StoredObject, authority_set_hash, body_hash, endpoint,
    25      purge_body, purge_target_set_hash,
    26  };
    27  
    28  use crate::error::{ClientError, Result};
    29  use crate::transport::{NetworkProfile, Transport, call, exchange};
    30  
    31  /// Where the client's notion of "now" comes from.
    32  ///
```

Lines 20–34:

```text
    20  use fubix_proto::time::Timestamp;
    21  use fubix_proto::wire::{
    22      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
    23      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
    24      ResponseKind, ServerAuthority, StoredObject, authority_set_hash, body_hash, endpoint,
    25      purge_body, purge_target_set_hash,
    26  };
    27  
    28  use crate::error::{ClientError, Result};
    29  use crate::transport::{NetworkProfile, Transport, call, exchange};
    30  
    31  /// Where the client's notion of "now" comes from.
    32  ///
    33  /// Assumption `A-08`: device time is untrusted. It is used to *request* an
    34  /// expiry and to stamp a revision the author admits to writing; the service
```

## Relevant unchanged file: `crates/fubix-client/src/lib.rs`

Lines 5–19:

```text
     5  //! ## Layers
     6  //!
     7  //! ```text
     8  //! transport   how bytes reach the service, and what that says about your address
     9  //! session     five protocol calls; locators, sealed objects, signed requests
    10  //! drop        revisions, the DAG, visibility, merges, rotation, purge
    11  //! grants      invitation, offer, countersigned acceptance
    12  //! shelf       the collection of Drops, and how it is recovered
    13  //! local       encrypted device state and the transaction journal
    14  //! status      what the interface must say about all of the above
    15  //! ```
    16  //!
    17  //! Only [`transport`] performs I/O with a socket; everything above it is written
    18  //! against the [`transport::Transport`] trait, so the whole protocol runs in
    19  //! process in a test.
```

Lines 58–70:

```text
    58  
    59  pub use drop::{DeletionDrop, Drop, DropOptions, RepairAnchors, RepairDrop, RevisionView};
    60  pub use error::{ClientError, Result};
    61  pub use grants::{Delegate, OfferTerms};
    62  #[cfg(not(target_family = "wasm"))]
    63  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
    64  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
    65  pub use session::{Accepted, Clock, Session};
    66  pub use shelf::{Shelf, ShelfProfile};
    67  pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
    68  #[cfg(not(target_family = "wasm"))]
    69  pub use transport::{HttpConfig, HttpTransport};
    70  pub use transport::{NetworkProfile, Transport, TransportError};
```

Lines 59–70:

```text
    59  pub use drop::{DeletionDrop, Drop, DropOptions, RepairAnchors, RepairDrop, RevisionView};
    60  pub use error::{ClientError, Result};
    61  pub use grants::{Delegate, OfferTerms};
    62  #[cfg(not(target_family = "wasm"))]
    63  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
    64  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
    65  pub use session::{Accepted, Clock, Session};
    66  pub use shelf::{Shelf, ShelfProfile};
    67  pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
    68  #[cfg(not(target_family = "wasm"))]
    69  pub use transport::{HttpConfig, HttpTransport};
    70  pub use transport::{NetworkProfile, Transport, TransportError};
```

## Relevant unchanged file: `crates/fubix-client/src/shelf.rs`

Lines 305–319:

```text
   305              .get(&scope)
   306              .and_then(|entry| entry.checkpoint.clone())
   307          else {
   308              return Ok(());
   309          };
   310          Self::verify_checkpoint(head, manifest, &previous)
   311      }
   312  
   313      /// Checks a freshly authenticated Head against a checkpoint before any
   314      /// history reachable from that Head is accepted or rendered.
   315      pub fn verify_checkpoint(
   316          head: &HeadState,
   317          manifest: Digest,
   318          previous: &Checkpoint,
   319      ) -> Result<()> {
```

Lines 310–324:

```text
   310          Self::verify_checkpoint(head, manifest, &previous)
   311      }
   312  
   313      /// Checks a freshly authenticated Head against a checkpoint before any
   314      /// history reachable from that Head is accepted or rendered.
   315      pub fn verify_checkpoint(
   316          head: &HeadState,
   317          manifest: Digest,
   318          previous: &Checkpoint,
   319      ) -> Result<()> {
   320          Self::verify_checkpoint_floor(head, manifest, previous)?;
   321          if head.generation != previous.generation {
   322              return Err(ClientError::Verification(
   323                  "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
   324              ));
```

Lines 315–329:

```text
   315      pub fn verify_checkpoint(
   316          head: &HeadState,
   317          manifest: Digest,
   318          previous: &Checkpoint,
   319      ) -> Result<()> {
   320          Self::verify_checkpoint_floor(head, manifest, previous)?;
   321          if head.generation != previous.generation {
   322              return Err(ClientError::Verification(
   323                  "a newer Head requires an authenticated authorization-chain ancestry proof".into(),
   324              ));
   325          }
   326          Ok(())
   327      }
   328  
   329      /// Checks rollback/witness metadata before the caller authenticates exact
```

## Relevant unchanged file: `crates/fubix-client/src/mutation.rs`

Lines 125–139:

```text
   125          })
   126      }
   127  }
   128  
   129  /// Durability boundary invoked by [`crate::Drop`] around its exact CAS.
   130  pub trait MutationJournal: core::fmt::Debug {
   131      /// Persists the exact expected successor before the CAS request is sent.
   132      fn prepare<'a>(
   133          &'a self,
   134          mutation: &'a PendingMutation,
   135      ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;
   136  
   137      /// Atomically anchors the accepted successor before success is returned.
   138      fn accepted<'a>(
   139          &'a self,
```

## Relevant unchanged file: `crates/fubix-client/src/drop.rs`

Lines 1–10:

```text
     1  //! Drop operations: the revision DAG, visibility, merges, rotation, and purge.
     2  //!
     3  //! # The shape of a Drop on the wire
     4  //!
     5  //! ```text
     6  //! Head        independently encrypted cells, compare-and-swapped as one bundle
     7  //!   ├─ heads[]           hashes of the current revision tips
     8  //!   ├─ visibility_tip    hash of the newest visibility event
     9  //!   ├─ key_epoch         which content key seals everything at this epoch
    10  //!   └─ grants[]          the authority set, mirrored to the service
```

Lines 61–75:

```text
    61  use fubix_proto::suite::Version;
    62  use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    63  use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};
    64  
    65  use crate::error::{ClientError, Result};
    66  use crate::mutation::{MutationJournal, PendingMutation};
    67  use crate::session::Session;
    68  
    69  /// Largest number of revisions a single traversal will visit.
    70  ///
    71  /// A bound, not a limit on history: it stops a hostile or corrupt graph from
    72  /// making a client walk forever, and it is far above any history a 180-day Drop
    73  /// can accumulate at a sane edit rate.
    74  pub const MAX_TRAVERSAL: usize = MAX_HISTORY_OBJECTS as usize;
    75  
```

Lines 171–185:

```text
   171      authorization_locators: BTreeSet<Locator>,
   172      authorization_manifests: BTreeMap<u64, (Digest, Digest)>,
   173      historical_grants: Vec<GrantRecord>,
   174      pending_repair_evidence: Option<RepairEvidence>,
   175      pending_policy_evidence: PolicyTransitionEvidence,
   176      mutation_journal: Option<Arc<dyn MutationJournal>>,
   177      options: DropOptions,
   178  }
   179  
   180  /// A controller-only recovery handle that has authenticated the Head but has
   181  /// deliberately not trusted or traversed the current history.
   182  ///
   183  /// Its restricted interface prevents a caller from accidentally treating
   184  /// unverified history as an ordinary opened Drop. The only state-changing path
   185  /// is a quarantining repair, which returns a normal fully usable [`Drop`].
```

## Relevant unchanged file: `crates/fubix-web/src/engine.rs`

Lines 18–32:

```text
    18  use fubix_client::session::Clock;
    19  use fubix_client::shelf::Shelf;
    20  use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
    21  use fubix_client::transport::Transport;
    22  use fubix_client::{
    23      ClientError, Drop, MutationJournal, PendingMutation, RevisionView, Session, ShelfProfile,
    24  };
    25  use fubix_proto::capability::Capability;
    26  use fubix_proto::codec::Decode;
    27  use fubix_proto::crypto::{SymmetricKey, hash};
    28  use fubix_proto::ids::DropScope;
    29  use fubix_proto::keys::{DropSecrets, PersistenceLevel, PersonaKeys, RecoveryKey};
    30  use fubix_proto::objects::{AttributionMode, Document, Grant, HeadState};
    31  use fubix_proto::recovery;
    32  use fubix_proto::sigil::Sigil;
```

Lines 66–80:

```text
    66      pub capability: Capability,
    67      /// The current Head.
    68      pub head: HeadState,
    69      /// Signed aggregate manifest digest for rollback checkpointing.
    70      pub head_manifest: fubix_proto::crypto::Digest,
    71      /// The reconstructed content, absent when the history has been purged.
    72      pub document: Option<Document>,
    73      /// The revision timeline.
    74      pub history: Vec<RevisionView>,
    75  }
    76  
    77  /// The browser engine.
    78  pub struct Engine {
    79      origin: String,
    80      transport: Arc<StepTransport>,
```

Lines 219–233:

```text
   219              .lock()
   220              .unwrap_or_else(PoisonError::into_inner) = pending;
   221          Ok(())
   222      }
   223  
   224      fn mutation_journal(&self) -> Result<Arc<dyn MutationJournal>, ClientError> {
   225          Ok(self.browser_mutation_journal()?)
   226      }
   227  
   228      fn browser_mutation_journal(&self) -> Result<Arc<BrowserMutationJournal>, ClientError> {
   229          let key = self.state_key().ok_or_else(|| {
   230              ClientError::Verification(
   231                  "protocol v10 requires a Recovery Key before browser mutation".into(),
   232              )
   233          })?;
```

## Relevant unchanged file: `crates/fubix-web/src/abi.rs`

Lines 584–598:

```text
   584          (unsafe { (input_str(link, link_len), input_str(token, token_len)) })
   585      else {
   586          set_error("the link or Grant token is not valid UTF-8");
   587          return 0;
   588      };
   589      start(engine, |engine| engine.install_grant(link, token))
   590  }
   591  
   592  /// Starts removing a Drop from the service.
   593  ///
   594  /// # Safety
   595  ///
   596  /// Every pointer argument must address the stated number of initialised bytes,
   597  /// which must remain valid for the duration of the call.
   598  #[unsafe(no_mangle)]
```

## Relevant unchanged file: `crates/fubix-server/tests/service.rs`

Lines 22–36:

```text
    22  use fubix_proto::padding::Profile;
    23  use fubix_proto::rights::Rights;
    24  use fubix_proto::suite::Version;
    25  use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    26  use fubix_proto::wire::{
    27      Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeManifest, PurgeRequest,
    28      QuotaRequest, QuotaResponse, RejectionCode, RequestContext, ResponseKind, ServerAuthority,
    29      SignedRequest, body_hash, endpoint, purge_target_set_hash,
    30  };
    31  use fubix_server::config::{AdmissionConfig, Config, ShellConfig, StorageConfig};
    32  use fubix_server::{AppState, Clock, build_state};
    33  use http::{Request, StatusCode};
    34  use tower::ServiceExt as _;
    35  
    36  const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);
```

Lines 24–38:

```text
    24  use fubix_proto::suite::Version;
    25  use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    26  use fubix_proto::wire::{
    27      Admission, CasRequest, CreateRequest, FetchRequest, Operation, PurgeManifest, PurgeRequest,
    28      QuotaRequest, QuotaResponse, RejectionCode, RequestContext, ResponseKind, ServerAuthority,
    29      SignedRequest, body_hash, endpoint, purge_target_set_hash,
    30  };
    31  use fubix_server::config::{AdmissionConfig, Config, ShellConfig, StorageConfig};
    32  use fubix_server::{AppState, Clock, build_state};
    33  use http::{Request, StatusCode};
    34  use tower::ServiceExt as _;
    35  
    36  const T0: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);
    37  
    38  fn owner() -> SigningKey {
```

Lines 252–266:

```text
   252          object_kind,
   253      }
   254      .sign(key)
   255  }
   256  
   257  fn manifest(targets: &[Locator]) -> PurgeManifest {
   258      PurgeManifest {
   259          operation_id: RequestNonce::from_bytes([0xF0; 16]),
   260          target_set_hash: purge_target_set_hash(targets),
   261          total_targets: u32::try_from(targets.len()).unwrap(),
   262          batch_count: u32::from(!targets.is_empty()),
   263      }
   264  }
   265  
   266  /// The complete object lifecycle over the real endpoints, including the
```

## Relevant unchanged file: `crates/fubix-server/src/collector.rs`

Lines 39–53:

```text
    39          if !report.is_empty() {
    40              tracing::info!(
    41                  objects = report.objects_expired,
    42                  tombstones = report.tombstones_released,
    43                  nonces = report.nonces_reclaimed,
    44                  purge_batches = report.purge_batches_reclaimed,
    45                  "collected"
    46              );
    47          }
    48  
    49          // A backlog drains at full speed; an idle service waits.
    50          let delay = if report.more_work {
    51              Duration::from_millis(0)
    52          } else {
    53              interval
```

## Relevant unchanged file: `crates/fubix-server/src/config.rs`

Lines 95–109:

```text
    95      pub max_batch: usize,
    96      /// Depth of each shard's write queue, which is the backpressure point.
    97      pub queue_depth: usize,
    98      /// Page cache per shard, in bytes.
    99      pub cache_bytes: usize,
   100      /// Whether each commit is fsynced. Never `false` in a deployment.
   101      pub durable: bool,
   102      /// Whether to repair cross-table inconsistencies at startup.
   103      pub repair_on_open: bool,
   104  }
   105  
   106  impl Default for StorageConfig {
   107      fn default() -> Self {
   108          Self {
   109              path: PathBuf::from("./fubix-data"),
```

## Relevant unchanged file: `crates/fubix-server/src/api.rs`

Lines 10–24:

```text
    10  use fubix_proto::codec::{Decode, Encode};
    11  use fubix_proto::crypto::random;
    12  use fubix_proto::objects::{Discriminator, ObjectKind};
    13  use fubix_proto::padding::{self, Profile};
    14  use fubix_proto::wire::{
    15      self, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
    16      RejectionCode, ResponseKind, body_hash, endpoint,
    17  };
    18  use fubix_store::{CasCommand, CreateCommand, PurgeCommand};
    19  use http::StatusCode;
    20  
    21  use crate::admission::Verdict;
    22  use crate::state::AppState;
    23  
    24  /// The padding profile used for transport frames.
```

Lines 13–27:

```text
    13  use fubix_proto::padding::{self, Profile};
    14  use fubix_proto::wire::{
    15      self, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
    16      RejectionCode, ResponseKind, body_hash, endpoint,
    17  };
    18  use fubix_store::{CasCommand, CreateCommand, PurgeCommand};
    19  use http::StatusCode;
    20  
    21  use crate::admission::Verdict;
    22  use crate::state::AppState;
    23  
    24  /// The padding profile used for transport frames.
    25  ///
    26  /// Fixed rather than negotiated: a per-request choice would itself be a
    27  /// distinguisher, and §20.3 requires that frames be padded as well as objects.
```

Lines 31–45:

```text
    31  pub fn router(state: AppState) -> Router {
    32      Router::new()
    33          .route(endpoint::FETCH, post(fetch))
    34          .route(endpoint::CREATE, post(create))
    35          .route(endpoint::CAS, post(compare_and_swap))
    36          .route(endpoint::PURGE, post(purge))
    37          .route(endpoint::QUOTA, post(quota))
    38          .with_state(state)
    39  }
    40  
    41  /// A protocol answer, plus whether it should be delayed to the failure floor.
    42  struct Answer {
    43      body: Vec<u8>,
    44      uniform: bool,
    45  }
```
