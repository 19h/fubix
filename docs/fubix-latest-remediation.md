# Latest-review remediation and verification ledger

The latest review's FZ-01 and FZ-02 are corrected. The two separately identified
protocol requirements are implemented as atomic content-history compaction and
independently verified signed messages between the existing local storage shards
[A1–A4]. The review's earlier collector correction remains covered by the native
regressions [A5]. This disposition covers the enumerated contracts below.

| Requirement | Implemented result | Primary evidence |
|---|---|---|
| FZ-01: AppleDouble ZIP metadata | Git-derived source ZIPs exclude filesystem metadata; conventional AppleDouble names are ignored locally and rejected if committed into exported roots. Modified/untracked source still blocks export. Existing output files and symlinks are preserved. | [Exporter](../scripts/export-source.sh), [23 fixture tests](../scripts/test-source-export.py), actual 386-file ZIP/directory readback below |
| FZ-02: depth-dependent complexity | The previous ledger now states expected `O(LD)` time and stored string data; fixed depth is an explicit condition for `O(L)`. | [Corrected ledger](fubix-archive2-remediation.md), derivation below |
| Atomic retained-history compaction | Distinct signed `CompactHistory` operation atomically selects the parentless snapshot, records the complete server-derived content inventory and exact command, and installs destructive state/freeze. Native, CLI and browser paths journal before begin and retire only after authenticated local anchoring. | [Protocol contract](fubix-atomic-compaction-node-receipts.md), [storage transaction](../crates/fubix-store/src/engine.rs), [native API](../crates/fubix-client/src/drop.rs), [integration tests](../crates/fubix-client/tests/protocol.rs) |
| Signed inter-node receipts | Separate persistent shard identities; pinned ordered membership; signed authorization, committed dispositions, terminal proof and committed acknowledgments; recipient verification before accounting/cleanup. Public `SignedDestructiveReceipt` verification accepts separately pinned keys. | [Wire types/verifier](../crates/fubix-proto/src/node.rs), [membership and binding](../crates/fubix-store/src/node.rs), [commit boundaries](../crates/fubix-store/src/shard.rs) |
| Existing cleanup isolation and cursor lifecycle | Invalid records remain ineligible while independent valid cleanup can commit. The deleted cursor row remains an exclusive boundary. | Native 192-schedule fixture, two focused Miri runs, checked adversarial model |

The node requirement uses the repository's local-shard topology [A3]. Separate
operators, a remote federation and independently pinned client-RPC attestation
are outside this implementation. The client RPC's semantic receipt remains
request-bound. The signed wrapper and internal node protocol have explicit
verification APIs; no untrusted message installs its own verification key.

Full compaction removes content history and preserves the administrative proofs
needed for clean-client authentication. Selective Purge creation remains disabled
under its distinct legacy operation code. Whole-Drop Delete remains a separate
terminal operation. These distinctions are enforced in the wire types and public
CAS path; the nested compaction CAS cannot be submitted independently.

## Source and evidence identity

| Identity | Value |
|---|---|
| Reviewed baseline | `f100aa127682199e7fdd9df5d1860ff7dfe008e9` |
| Baseline tree | `751c5fc5a3de26c7cf722b9305616bbbe1e47c5d` |
| Packaging/complexity commit | `3f640b800432f756a0f8ef250ebb5b59b88711d2` |
| Protocol implementation commit | `ec581a75a505dbd439231a4935d80c866c6e7297` |
| Implementation tree | `f2d0edbcedc782038459c2cf71ca7159c1c3d8fc` |
| Release build revision | `6e2bcb5d45d37e0188079c198bdc42eaa3dc65e5` |
| Release build tree | `cf78bfd641eb7f01ae770a5f3a2bea757a7b724c` |

The release revision adds only README documentation to the implementation commit.
Subsequent commits assemble this ledger and verification evidence. The
[file manifest](security-review/fubix-latest-remediation-files.json) records all
386 exported file identities at the release revision, the six preserved inputs,
the logs and the new evidence documents. It intentionally excludes its own hash
to avoid self-reference. The final delivery ZIP is exported after these evidence
documents are committed; its separate readback manifest binds every delivered
file to that final commit.

All 375 baseline comparison identities, 31 declared hashes, 374 baseline export
identities and four older retained input hashes were checked directly against
the named Git revision. The six latest-review inputs remain byte-identical:

| Input under `docs/` | SHA-256 |
|---|---|
| `fubix-latest-comparison.json` | `3045e5ae322830a2e423df667a86565bfce93844b6434484d72f96c968573ee7` |
| `fubix-latest-identity.json` | `764bdecab3ea70b164e3fdc705c682ad361cc4b77f2311353c6ed188d22972a1` |
| `fubix-latest-review-SHA256SUMS` | `2dd510518cc35c78f1992e57bcaab7a7867f0e95079dd5e207471be9900c9ea7` |
| `fubix-latest-review.md` | `e5ddfcd554359aeb47a3980b55a31971b2b4581b40e51fe1fbbff0c62382e1c9` |
| `fubix-latest-source-evidence.txt` | `535355dc6bbd92ca3968c71f2277b645b5999e6848e34b17b9e006b503e98bb1` |
| `fubix-latest-verification.txt` | `cc43b9c096c7765b91e239297c6e426e089a2cbf8f6cff877e2a24e69bc62da3` |

The original `fubix.zip` and `fubix-f100aa1-source.tar.xz` were not supplied in
this workspace. Their original archive bytes are **unknown** here; their quoted
digests belong to the preserved review. This pass authenticates the supplied
review files and Git objects, and measures the new archives it actually creates
[A1].

## Completed verification

The [execution transcript](security-review/fubix-latest-remediation-verification.txt)
contains commands, observed successful exits, output and raw-log hashes. It
includes the independent source verifier used for readback. Execution took place
on macOS/aarch64 with pinned Rust 1.90.0 for workspace/native builds. A later
environment snapshot records the installed nightly used by the Miri command;
the nightly alias itself is not a pinned version [A8].

| Gate | Observed result and scope |
|---|---|
| Locked workspace, all targets/features | **542 passed**, zero failures |
| Formatting, Clippy `-D warnings`, rustdoc `-D warnings` | PASS |
| Source exporter fixtures | **23 passed**; directory and actual ZIP round trips, metadata injection, source dirtiness and destination preservation |
| Release verifier fixtures | **8 passed** |
| Mach-O normalizer fixtures | **2 passed**; actual macOS signing/execution included |
| Executable model suite | All 17 checked outputs match |
| New compaction/node composition model | **24 states, 52 transitions**; split-cutover negative control rejected; 8 symbolic substitution probes rejected |
| Existing v10 TLC model | **894648 distinct states**, complete finite search, no error |
| Existing v10 ProVerif model | All checked authorization correspondence queries true |
| Miri | Two named engine tests passed: malformed-expiry isolation and boundary deletion/repair |
| Real Chromium workflow | Confirmed compaction preserves content, advances generation once, leaves one history entry and durably retires the destructive journal; later Delete succeeds |
| Real native CLI | LocalOnly and Recoverable profiles pass confirmation, lost committed reply/exact retry, content preservation, edit/repeat and later Delete |
| Actual older binary on new storage | Schema-2 binary exits 1 with unsupported-schema error; current binary exits 0 |
| Python/shell/JavaScript syntax | PASS; 60 Python sources, 9 shell scripts and 6 JavaScript modules |
| WASM module shape | Valid; one `fubix::host_random` import, 38 exports including compaction |
| Canonical WASM correspondence | Two fresh linux/amd64 builds equal checked-in WASM; repeated during release staging |
| Complete release reproducibility | Two isolated native build directories; all **9 assets plus manifest** byte-identical |
| Staged release readback | Canonical manifest and all asset hashes verified; both Mach-O signatures pass strict verification; both native binaries execute `--version` |
| Actual source export at release revision | ZIP CRC, 386 files/bytes/modes equal Git and directory export; no duplicate/colliding/prohibited entries; six inputs preserved |

The exact workspace arithmetic is:

`27 + 57 + 44 + 284 + 0 + 25 + 0 + 12 + 42 + 28 + 23 = 542`.

The collector fixture separately enumerates `4! × 4 × 2 = 192` schedules within
one native test. These schedules are not added again to the test-function count.
The two Miri results are also additional executions of existing tests, rather
than two new workspace tests.

The new native crash fixture aborts real subprocesses with live Store handles
before begin, after the atomic begin commit and after terminal completion.
Reopen checks authenticated Head generation, freeze, autonomous server resume,
stable node identities, exact client replay, clean-client document reconstruction
and journal retirement. Network fixtures additionally cover loss before delivery,
loss after commit and a false rejection. These observations do not simulate
sudden power loss [A2]. The new finite model assumes transaction and signature
primitives; the pre-existing TLC/ProVerif results do not prove the new protocol.

Initial type/lint errors and test-fixture errors were corrected before the
completed runs above. The browser generation selector had combined adjacent
generation and lifetime text; the final assertion targets the generation element.
The repeated-compaction native fixture now completes the ordinary mutation's
required publication phase. The journal-overlap guard remains enforced.

## Build and archive measurements

| Artifact at release revision | Bytes | SHA-256 |
|---|---:|---|
| `fubix` | 6820048 | `2ba2ccb22439d5e4bf4566e2c6c60001074472bf0be076bc5b13e6a5b4c56614` |
| `fubixd` | 4465504 | `33dd077c28ea84b214e881fd71edb3c859a4a269817b965012b13f10ef20e32d` |
| `web/fubix_web.wasm` | 1629267 | `f4d2df2916265568f9ea517a6e6dd81473010baebbe837d620c2ed53a9a35245` |
| `release-manifest.json` | 1660 | `32f64789e40c104b2e1831cc17e3afc01b4a4b95e59b32b43a8af54183f5b4f0` |
| `fubix-6e2bcb5-source.zip` | 6977647 | `e0bb32263eace659099b8de45af11877620da50ab249cbd334eb4db1508fb266` |

The ZIP above is the measured source export of the release revision, before
this ledger is added. Its single deliberately omitted tracked path is
`fubixd.toml`. The final delivery ZIP adds the committed evidence documents and
has its own digest in the accompanying final readback manifest.

WASM uses the pinned canonical builder
`rust@sha256:618466f4caae45cd6b7b6adfa98764ad462aacf67e7149c6d277c625da9f1282`
on linux/amd64 at `/usr/src/fubix`. Package installation still accesses configured
repositories. Native output equality applies to the two builds on this host;
neither cross-platform native equality nor hermetic builds are claimed [A8].
Mach-O normalization retains a valid ad-hoc signature. It is not a publisher
signature or independent build attestation.

## Assumption register and falsification probes

The protocol-specific P1–P7 register in the
[protocol contract](fubix-atomic-compaction-node-receipts.md#assumption-register-and-falsification-probes)
is incorporated here. The following assumptions cover the overall disposition:

| ID | Assumption; dependent results | Falsification probe and observed boundary |
|---|---|---|
| A1 | The six supplied review files and named baseline identify the requested comparison; scope/identity closure | Recompute all input digests and baseline Git-blob identities. Original ZIP/TAR bytes unavailable; no new claim about those bytes. |
| A2 | redb's configured commit durability and atomicity hold; compaction/recovery | Live-process abort/reopen at three boundaries and source inspection of transaction-fatal post-CAS errors. Hardware/power-loss behavior remains unknown from these tests. |
| A3 | A node is an existing local storage shard; signed-node closure | Distinct keys persist across restart; recipient verification rejects altered fields, partitions, phases and membership. Remote operators are absent. |
| A4 | Cryptographic primitives, signing seeds and pinned trust state retain their specified properties; provenance | Actual signature tampering, key replacement, missing pins, duplicate/omitted replies and unsigned-new-evidence probes fail. All local keys share the host's administrative boundary. Full replacement of data plus trust state needs an external pin to detect. |
| A5 | Commits and retries eventually succeed; conditional cleanup/compaction progress | Bounded schedules, starvation/cursor models, crash/replay and independent-shard progress tests pass. Permanent I/O failure or unbounded interference does not acquire a completion deadline. |
| A6 | Controller-created ciphertext encodes the intended reconstructable current Document; semantic preservation | Native, CLI and browser round trips compare content; unselected inventory is removed and clean-client open succeeds. The server cannot independently decrypt opaque payloads. Administrative proof quotas remain. |
| A7 | Conventional AppleDouble paths are packaging metadata; hash-table operations have expected constant lookup cost and Unicode expansion is bounded for the fixed implementation; export/complexity | Actual metadata-injected ZIP extraction exports unchanged source; metadata cannot mask tracked changes or ordinary untracked source. Committed metadata is rejected. Increasing one-character path depth falsifies unconditional linear time/space. |
| A8 | The recorded toolchains, host and canonical container describe the tested builds; execution/reproducibility | Two clean builds compare every staged byte; source and log hashes are recorded. Authenticity of this runner is not independently attested; the nightly alias and package repositories are not hermetic inputs. |

## Algorithmic accounting

For the exporter, let `L` be total input path-component character data and `D`
maximum component depth. The validation algorithm constructs each complete
prefix, normalizes/case-folds it, and records its original spelling in a map:

```text
for each committed path:
    reject prohibited components/suffixes
    for each nonempty component prefix:
        key = casefold(NFC(join(prefix, "/")))
        reject a different original spelling already stored under key
        store key and original spelling
require unchanged index/worktree and no ordinary untracked source
archive the pinned Git revision; CRC-check ZIP before exclusive publication
```

Prefix construction and storage have expected upper bound `O(LD)` time and
`O(LD)` string data [A7]. For one path with `d` single-character components,
prefix lengths sum to `Σ(i=1..d)(2i − 1) = d²` characters. This gives a direct
falsification probe for an unconditional `O(L)` claim. Fixed `D` reduces the
bound to `O(L)`. Archive byte streaming has additional `O(F)` work for `F`
exported bytes, apart from compression cost; CRC verification reads the archive.

Compaction/node bounds, variables and limits are specified in the
[protocol contract](fubix-atomic-compaction-node-receipts.md#algorithmic-bounds).
In particular, `4096 locator × 32 byte/locator = 131072 byte` is an exact
locator-payload bound, excluding allocation and codec overhead. These are
integer accounting identities, with no rounding error. Runtime latency and
throughput bounds are **unknown**; no performance measurements are inferred from
test durations or finite model counts.

## Bounded additional findings and quality gates

- **High impact:** an extracted nested CAS could restore split cutover. Public
  CAS and its replay path now reject the compound operation.
- **High impact:** persisted signing seeds introduce file-confidentiality state.
  Unix shard files are restricted to mode `0600` before seed persistence.
- **High impact:** older schema-2 binaries would ignore new node verification
  tables. Schema 3 prevents downgrade; the actual older binary refuses it.
- **Medium impact:** CLI retry could start a second compaction or expect an
  ordinary CAS journal. It now resumes the exact pending command and publishes
  the already anchored Shelf; both profiles are exercised through the CLI.
- **Medium impact:** unreachable persisted content escapes a client graph walk.
  Compaction derives inventory from the authoritative server anchor index.
- **Medium impact:** the previous generic crash fixture dropped the Store before
  abort. It now aborts with live handles; the new compaction fixture does likewise.
- **Medium impact:** retained authorization proofs consume their existing quota.
  Content compaction does not promise unlimited authorization-history growth.

| Gate | Disposition |
|---|---|
| QG1 | PASS: technical implementation and measured evidence require no ethical judgment. |
| QG2 | PASS: A1–A8 and incorporated P1–P7 identify assumptions, dependent results and falsification probes. |
| QG3 | PASS within the stated contracts: both numbered findings, both protocol requirements under A3, existing collector preservation and delivery verification are covered. |
| QG4 | PASS: exact integer counts, explicit character/byte units, reproducible commands and qualified asymptotic bounds; unknown performance is identified. |
| QG5 | PASS within A1–A8: legacy operation codes, node trust scope, schema upgrade/downgrade, partial delivery and journal/crash boundaries are distinguished and checked. |
| QG6 | PASS: source objects, immutable review inputs, byte manifests and actual execution output support the claims. RFC 8032 and RFC 8949 are cited in the protocol contract for the underlying signature/encoding specifications. No independent runner attestation is inferred. |
| QG7 | PASS: the bounded additional findings above were implemented or explicitly incorporated into the contract and its limits. |
