---
title: Clean-room ARTEX exploration ledger and porting architecture — notes
pipeline_id: 56f1bb2d-cc85-42c6-940c-ea83d8e91068
---

# Clean-room ARTEX exploration ledger and porting architecture — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
  - `PR-scorchkit-policy-before-effects-001`: graph intents retain requirements but never
    authorize or execute them.
  - `PR-scorchkit-proof-evidence-own-provenance-001`: facts and hypothesis transitions cite exact
    typed references; labeled host/model context cannot become scanner proof.
  - `PR-scorchkit-correlation-work-budget-001`: graph nodes, edges, references, dependency walks,
    coverage entries, and frontier fan-out each receive independent hard limits.
  - `PR-scorchkit-lifecycle-authority-monotonic-001`: later graph stages cannot reconstruct or
    enlarge authority from earlier plan context.
  - `PR-scorchkit-public-typed-canonical-redaction-001`: the compiler normalizes/redacts input and
    `validate` rejects noncanonical public/deserialized values.
  - `PR-scorchkit-immutable-corpus-exact-validation-001`: schema labels bind complete semantics,
    so validation covers exact node/edge/state rules rather than only version and counts.
  - `PR-scorchkit-workflow-gap-no-broad-substitution-001`: blocked intent or missing coverage stays
    visible; the frontier does not invent a broader substitute.
  - AAR-016, AAR-017, AAR-029, and AAR-030: keep proposals inert, preserve evidence authority,
    revalidate consumers, and expose gaps explicitly.
  - ARTEX source pins: `BaaRai/ARTEX@490b4e6` and
    `failsafe-security/artex@388b1a3`, inspected as source only and never executed.
- Approach change from recall and recon: do not port ARTEX's worker shell loop, MITM proxy,
  interception rules, model pool, or asset store. ScorchKit already has stronger policy, evidence,
  job, adapter, and model seams. Port only the missing exploration/coverage domain contract.
- Operator confirmation: the owner's request to fully research ARTEX and implement its useful
  high-level concepts authorizes this clean-room, first-domain-slice plan; confirmed through the
  repository phase transition.

## Phase 2 — Design

- Architecture:
  - Add `scorchkit.exploration-ledger/v1` as an immutable canonical snapshot compiled from
    `ExplorationLedgerInput`. Compilation normalizes and redacts text, sorts set-like values,
    validates graph and lifecycle invariants, derives exact coverage and frontier documents, and
    hashes the complete identity-bearing document with the identity field absent.
  - Model six provider-neutral node payloads: goal, hypothesis, intent, fact, finding reference,
    and hint. Node identity is caller-stable but bounded and canonical. Finding/fact proof uses
    typed references to existing ScorchKit target, evidence, finding, attack-path, module-outcome,
    or test identities; no referenced record is copied or promoted.
  - Model relationships separately with a closed relation vocabulary and an exhaustive allowed
    source/target matrix. Intent dependencies are explicit intent IDs and are checked for unknown
    IDs, self-dependency, duplicates, and cycles with a bounded deterministic traversal.
  - Hypotheses carry an append-preserved transition history. The initial transition creates an
    open hypothesis. Close and reopen transitions alternate, require a bounded reason and exact
    typed references, and the declared state must equal the final transition.
  - Intents carry an inert exact operation ID, priority, dependencies, target references, expected
    evidence kinds, required `Capability` values, and strongest `EffectClass`. The compiler never
    sees an engagement or executor and therefore cannot authorize or start work.
  - Derive a frontier only for ready intents whose goal/hypothesis are open, dependencies
    succeeded, and run state is active. Every excluded ready/proposed intent gets a typed gap;
    ready items sort by descending priority then stable ID. Exceeding the ready cap fails rather
    than truncates.
  - Compile exact `(surface, risk_area)` coverage requirements and entries. Reported,
    no-issue-found, and ruled-out outcomes require references; ruled-out and not-applicable require
    a reason; needs-follow-up stays a gap. Missing requirements, proof, or reasons are explicit.
    Coverage is complete only for a succeeded run with no gaps.
  - `validate()` independently checks compiled/deserialized ledgers for schema, canonical text,
    identity, graph, history, coverage, and frontier parity. Consumers cannot rely on the compiler
    having been used.
  - Research documentation records pinned ARTEX sources, concepts, trust boundaries, safety and
    license differences, existing ScorchKit equivalents, this ticket's port, and phased deferred
    candidates. The implementation contains no ARTEX names or compatibility behavior.
- File manifest:
  - `crates/scorchkit-core/src/exploration.rs` — new domain types, compiler, validators, limits,
    identity, coverage, frontier, and focused unit tests.
  - `crates/scorchkit-core/src/lib.rs` — module and stable public exports.
  - `src/lib.rs` and `src/prelude.rs` — facade/prelude exports for common contract consumers.
  - `tests/exploration_ledger.rs` — external-crate construction, serde, facade, and
    provider-neutrality contract tests.
  - `docs/architecture/artex-clean-room-port.md` — source-pinned clean-room research and port map.
  - `docs/architecture/exploration-ledger.md` — shipped Rust architecture and invariants.
  - `docs/architecture/overview.md`, `docs/planning/ROADMAP.md`, and planning/AAR/knowledge files —
    durable navigation, completion evidence, and reusable lessons.
- Compatibility:
  - Additive Rust API only; no existing schema, config, database, CLI, MCP, report, or feature
    behavior changes.
  - `scorchkit-core` remains independent of CLI/MCP/storage and uses only its existing
    `scorchkit-policy`, serde, and digest/redaction dependencies.
  - JSON uses tagged snake-case enums and explicit v1 schema labels. No ARTEX schema is accepted.
- Security boundaries:
  - The graph has no executor, network client, filesystem handle, credentials, payload, prompt, or
    model adapter.
  - All free text is canonically redacted and single-line normalized before identity calculation;
    direct/deserialized noncanonical values fail validation.
  - Reference identities are opaque bounded labels and do not assert that the referenced object
    exists; a later persistence adapter must resolve and revalidate ownership transactionally.
  - Capability/effect labels are requirements only. A future dispatcher must reauthorize every
    target/effect through the ordinary engagement boundary.
- Regression test plan:
  - Exact canonical identity and order stability across permuted nodes, edges, references,
    requirements, and coverage entries.
  - Every node/edge kind, relation matrix arm, duplicate/unknown reference, independent count and
    byte boundary, text redaction, and provider-neutral wire label.
  - Hypothesis initial/close/reopen history, missing reason/evidence, illegal transition, declared
    state mismatch, and closed/reopened frontier behavior.
  - Intent dependency success/pending/failure, cycle/self/unknown dependency, goal state, run state,
    stable priority ordering, exact frontier cap, and preservation of capability/effect
    requirements without an authorization field.
  - Coverage outcome truth table, exact surface/risk matching, unexamined requirements, absent
    finding behavior, missing proof/reason, run completion states, and compiled parity validation.
  - Public facade/prelude availability, serde round-trip, tampered identity/frontier rejection, and
    source scan forbidding vendor-specific fields in the production module.
- Operator confirmation: the design implements the confirmed clean-room exploration slice and no
  execution surface; confirmed through the repository phase transition.

## Phase 3 — Implement

- Files and behavior changed:
  - Added `crates/scorchkit-core/src/exploration.rs` with the provider-neutral v1 ledger schema,
    bounded typed nodes and relations, append-preserved hypothesis history, inert intent
    requirements, exact coverage derivation, deterministic frontier derivation, canonical
    redaction, stable identity, and independent public validation.
  - Re-exported the stable contract from `scorchkit-core`, the root crate, and the public prelude.
  - Added `tests/exploration_ledger.rs` with 15 external-crate contract tests for lifecycle,
    lineage, proof separation, coverage, dependency, canonicalization, tamper, resource-limit,
    public API, and provider-neutrality behavior.
  - Added the source-pinned clean-room concept analysis and shipped ledger architecture documents,
    then linked them from the architecture overview.
  - Self-review tightened duplicate handling: duplicate dependencies, references, expected evidence
    kinds, and capabilities now fail closed instead of being silently deduplicated. Intents must
    also retain at least one typed target reference.
- Design deviations:
  - Tests live in the root integration suite rather than as a second unit-test module in
    `scorchkit-core`; this exercises both facade exports and the real cross-crate public contract.
  - The implementation preserves the planned set-like canonical ordering but rejects duplicate
    values, matching locked decision 7 more strictly than the initial draft.
- Development verification:
  - `cargo check -p scorchkit-core` — passed.
  - `cargo clippy -p scorchkit-core --all-targets -- -D warnings` — passed.
  - `cargo test --test exploration_ledger --quiet` — 15 passed.
  - `cargo clippy -p scorchkit --test exploration_ledger --quiet -- -D warnings` — passed.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Set-like dependencies and references were sorted and silently deduplicated, conflicting with the locked fail-closed duplicate rule and hiding malformed lineage. | Medium | Fixed: duplicates in dependencies, typed references, expected evidence, and capabilities now return `Duplicate`; covered by integration tests. |
| 2 | Security/authority | An intent could be published with no target reference, leaving a future dispatcher without an explicit scope identity to resolve and reauthorize. | Medium | Fixed: every intent requires at least one typed `Target` reference; targetless input returns `Reference`. |
| 3 | Data integrity | `expected_evidence` accepted non-proof kinds such as model analysis, which could blur the distinction between expected scanner output and interpretation. | Medium | Fixed: only scanner-proof reference kinds are accepted; a model-analysis negative case is tested and documented. |
| 4 | Documentation | The canonicalization section still said set-like inputs were deduplicated after the implementation was tightened to reject duplicates. | Low | Fixed: architecture text now states sort-and-reject semantics. |
| 5 | Correctness | Full core-suite regression pass after the fixes found no additional lifecycle, graph, serialization, or compatibility regression. | None | No change; `cargo test -p scorchkit-core --quiet` passed 273 unit and 4 doc tests. |
| 6 | Simplification | A separate execution abstraction, persistence adapter, and model/planner loop would duplicate existing authority seams and expand this ticket without improving the inert contract. | None | Kept deferred as designed; the implementation remains one core module plus exports/tests/docs. |

## Phase 4 — Validate

- Tests run (commands and outcomes):
  - `cargo test --test exploration_ledger --quiet` — 15 passed.
  - `cargo clippy -p scorchkit --test exploration_ledger --quiet -- -D warnings` — passed.
  - `cargo clippy -p scorchkit-core --all-targets --quiet -- -D warnings` — passed.
  - `cargo test -p scorchkit-core --quiet` — 273 unit and 4 doc tests passed.
  - With canonical macOS temporary paths and a disposable local PostgreSQL 16 container,
    `cargo test --workspace --all-features --quiet` — passed across every workspace suite,
    including storage, release upgrade/restore, and team recovery tests.
  - `git diff --check` — passed.
- Gate run and receipt:
  - `bash bin/gate.sh --fast` — red: 9 passed, 5 failed, 8 fast-mode skips. Clippy feature
    matrix, rustdoc, gitleaks, suppressions, source bans, docs, TOML/spelling, and Semgrep passed.
  - The first all-feature gate run exposed macOS `/tmp` versus `/private/tmp` fixture assumptions;
    rerunning the exact workspace suite with canonical `TMPDIR` and `CARGO_TARGET_DIR` passed.
  - `cargo audit` and `cargo deny check` independently confirmed the delivery blocker: the
    pre-existing lock graph now matches 55 RustSec vulnerabilities published after the prior
    repository delivery, including patched-major upgrades such as `rmcp` and `zip` plus many
    transitive TLS, DNS, compression, SQLite, and transport advisories. Resolving that graph is a
    separate dependency/security campaign, not a safe incidental change to this feature ticket.
  - No DIFF receipt exists. The pipeline remains in validation and must not pass or archive until
    the ordinary DIFF gate is green.
- Documented skips with reasons:
  - `bash bin/mutants.sh --inspect` could not start because `cargo-mutants` is not installed.
  - Full DIFF coverage, mutation, browser, nextest, PostgreSQL, and CLI/MCP lanes were not launched
    after the static prerequisite failures. The host also lacks `cargo-machete`, `cargo-nextest`,
    and `cargo-llvm-cov`; current ShellCheck flags pre-existing SC2337 warnings in repository gate
    scripts. None was bypassed or suppressed.

### Roadmap Stage 0 delivery repairs

- The operator requested the roadmap implementation, starting with the delivery blockers.
  Resumed validation on the existing ticket. Both lockfiles matched HEAD at the start.
  Using the local RustSec database, the root lockfile had 55 vulnerability matches
  and the separate console lockfile had 17. Counts apply independently to each file.
- Updated the affected compatible dependencies in both lockfiles. Updating SQLx to 0.9.1
  allowed the patched SQLite binding. Updated the OSV ZIP and Grype Zstandard archive
  dependencies and handled ZIP filename decoding errors as OSV integrity errors.
  The 21 archive-refresh tests passed with the updated root lockfile.
- Rechecking with `cargo audit --no-fetch --json` reported one remaining root match,
  RUSTSEC-2026-0462 in rmcp, and zero console matches. The SDK's major upgrade affects
  public Rust types including the return type of `McpToolContract::annotations` and
  introduces a stateless remote protocol version. Preserve principal/session isolation
  and establish source compatibility expectations before migrating the adapter.
- Removed eight ShellCheck SC2337 early-reader races. Replaced GNU-only file inventory
  and comparison flags in release verification with portable equivalents. ShellCheck,
  release, pre-commit, feature-state, mutation runner, focused evidence, sealed baseline,
  pipeline and gate self-tests passed on macOS.
- Restored the console's separate sibling checkout from Ignibyte/rustal at the required
  revision. `bash bin/console.sh check` passed formatting, Clippy, 13 unit tests and
  five HTTP integration tests. All 15 exploration-ledger tests passed separately.
  A fresh `cargo audit --json` confirmed the single root match and the console
  recheck against the same database confirmed zero. Workspace rustfmt and
  `git diff --check` passed. The delivery receipt remains pending.
- Installed and checked cargo-mutants 27.1.0, cargo-nextest 0.9.152, cargo-llvm-cov
  0.9.3 and cargo-machete 0.10.1. Building cargo-machete required the host's
  Rust 1.98.1. ScorchKit validation used the project's pinned Rust 1.96.0.
- Built PostgreSQL 16.16 from its checksum-verified source in temporary storage,
  including pgcrypto. Started a SCRAM-authenticated loopback test cluster. The
  pipeline doctor confirmed readiness. The five gate 21 suites (MCP, storage,
  storage integration, team service and recovery) passed all 105 tests. A separate
  SQL query counted 14 successful migrations in the test database.
- The Rustal console browser harness now locates the debug binary under
  `CARGO_TARGET_DIR` when configured, as the build does on the workspace mount.
  Both UI harnesses passed their `css`, `browser` and `render` modes directly
  with the relocated binary, Node 22.23.5, Chrome 158.0.8127.108 and ChromeDriver
  158.0.8127.107. For the macOS delivery shell, put Node and ChromeDriver on
  PATH and set `SCORCHKIT_BROWSER` and `SCORCHKIT_CHROMEDRIVER` to the respective
  executable paths.
- The DIFF run with PostgreSQL ready passed 11 static lanes, failed three,
  skipped eight delivery lanes and produced no receipt. The release contract
  test still required the GNU spelling of the binary comparison. Updated it to
  assert the exact portable comparison used by the release script. All six release
  contract tests and the release qualification self-test then passed.
- Gate 6 also enforced RustSec's unsound and unmaintained advisories. Updated
  Tokio to 1.54.1 and root rustix to 1.1.6. A fresh cargo-deny run has two
  errors left: RUSTSEC-2026-0462 (rmcp) and RUSTSEC-2026-0543 (chrono).
  The latter has no patched release. The all-feature reverse tree includes
  ScorchKit's public timestamp types, croner, google-cloud-auth, oauth2, rmcp,
  schemars and SQLx. Replacing the root direct dependency alone cannot clear it.
- After the Tokio and rustix updates, `cargo test --workspace --locked --all-features`
  passed 2,319 tests with the disposable PostgreSQL cluster. Ten existing tests were
  marked ignored. The separate console compile then exposed Rustal SQLx macros
  attempting to validate queries against the ScorchKit schema. Scoped SQLx offline
  query checking to the console script and included Rustal's committed `.sqlx`
  metadata in its clean-source check. With a deliberately unreachable local
  `DATABASE_URL`, `bash bin/console.sh check` passed Clippy and all 18 tests.
  The workspace database tests above used the live database. No delivery receipt
  has been issued for this worktree.
- The operator approved the public API migrations. The root, development and MCP
  package requirements now resolve rmcp 3.12.1 with its optional chrono support
  disabled. Updated the tool/resource metadata type and server configuration.
  The advertised protocol ceiling matches the old SDK's 2025-11-25 ceiling.
  The remote adapter checks both HTTP and message lifecycle signals and sets
  the SDK body bound to the host's configured limit. Added a session protocol
  regression test. Compilation and runtime verification of this revision are pending.
- The root lockfile now resolves google-cloud-auth 1.16.0, whose direct timestamp
  dependencies use Jiff and time. The local RustSec database reported zero root
  vulnerability matches after this update. Its unmaintained chrono warning remains.
  The inspected registry metadata offers a Jiff backend for croner 5 and shows
  azure_identity 0.25 as the first post-0.22 stable series without a direct oauth2
  dependency. Scheduler and identity behavior still need qualification before
  changing those dependencies.
- Added an external-consumer control event regression fixture for UTC normalization,
  fractional precision, pre-epoch nanoseconds and leap seconds. Chrono's v1 serializer
  preserves a leap-second field of 60. Jiff 1.1 documents conversion of that field
  to 59 on parse, so a direct timestamp substitution would change event replay.
  Rustfmt, Cargo target discovery and diff checks passed. The new test and SDK
  edits still require runtime verification in the selected build environment.
- Provisioned a dedicated ARM64 Ubuntu 24.04 Lima VM named `scorchkit`. The
  guest has its own source copy and PostgreSQL database. No Mac folders or SSH
  agent are shared. Source edits on the Mac require an explicit copy into the
  guest. Dependency downloads run under the guest provisioning account.
- From the Mac, use `limactl start scorchkit` when the VM is stopped. Run
  checks with `limactl shell --workdir=/ scorchkit -- scorchkit-build COMMAND`.
  For example, use `cargo test --locked --test exploration_ledger` for COMMAND.
  The wrapper enters the guest checkout as the unprivileged `scorchbuild` user
  with offline Cargo resolution. Its firewall rejected a direct non-loopback
  connection in a smoke test. Guest peer authentication worked for
  `postgresql:///scorchkit_test?host=/var/run/postgresql`.
  Use `limactl stop scorchkit` to shut down the VM and preserve its disk.
- The first isolated MCP compile reached ScorchKit and exposed outstanding
  rmcp 3.12.1 API changes in tool results, prompt roles, resource descriptions,
  response wrappers and output schemas. The command was
  `cargo check --locked --features mcp --all-targets --message-format short`.
  Compiler output is on the VM in `/var/tmp/scorchkit-mcp-check.log`.
- All 15 exploration ledger tests and all four public control contract tests
  passed inside the guest, including the v1 timestamp replay fixture. After
  stopping and starting the VM, the same 19 tests passed again, the test
  database was accessible, and the build account's direct outbound TCP check
  incremented the firewall rejection counter. The full delivery gate is pending.
- Migrated the read-only MCP resource and template descriptions, read response
  and client fixture to rmcp 3. The project modification annotation retains the
  original UTC spelling and fractional precision. The VM compiler no longer
  reports errors in the resource module. Full MCP compilation and the
  end-to-end resource client test remain pending.
- Pinned the v1 tool-result schema to the client deserialization contract after
  the new SDK switched output generation to serialization rules. All eight
  `scorchkit-mcp` package tests passed, including comparison to the unchanged
  public schema fixture.
- The resource review found that the single-scan read checked for an existing
  project but fetched the scan by ID alone. Its query now binds both project
  and scan identity. All 12 PostgreSQL storage integration tests passed in
  the VM, including reads under the owning and unrelated project and a raw
  SQL timestamp check at microsecond precision on both sides of the Unix epoch.
- Centralized engagement expiry in the policy package and removed the direct
  chrono dependency from the configuration package. With the team feature
  enabled in the guest, 78 configuration tests, 20 policy tests and six
  control HTTP transport tests passed. Other packages still depend on chrono.
- Strict Clippy passed for the root team feature and the configuration, policy
  and MCP contract packages across all targets. The final root MCP feature
  check still reports five library errors in tool result and prompt adapters.
  Its log is `/var/tmp/scorchkit-mcp-resource-check.log` in the guest.
- Updated the quarantined Azure identity dependency from 0.22 to 1.0.0 and
  Azure Core to 1.1.0. The old SDK's native default builder selected only
  the Azure CLI. The adapter now requests that credential explicitly. The
  new SDK needs Azure CLI 2.54 or later if the test-only adapter is used
  with live credentials. No CLI, cloud account or live token was used in
  validation. All 15 Azure fixture tests and the separate production registry
  exclusion test passed. The root lockfile no longer contains oauth2.
- Migrated the database cursors for projects, targets and jobs to SQLx's
  `time::OffsetDateTime` codec. The `large-dates` feature retains support for
  legacy rows with extended years. A PostgreSQL test pages through year
  10001, checks the UUID tie-breaker and distinguishes adjacent microseconds.
  All 13 storage integration tests and the persistent control pagination
  test passed with the guest database. The 15 ledger and four control
  contract tests passed, including offset-normalized fractional leap seconds
  and an extended year crossing back into the four-digit range.
- Provisioned cargo-audit 0.23.0 and cargo-deny 0.22.3 in the VM's
  unprivileged account. Both lockfiles reported zero vulnerability matches
  against RustSec commit `8dd68b7c17215d78c6e099d5b13e1443128276df` with
  other warnings. With the complete dependency cache and the same advisory
  snapshot, `cargo deny --offline --locked check` reported one error for
  unmaintained chrono. Bans, licenses and sources had zero errors. These
  checks did not issue a delivery receipt. An additional all-feature deny run
  reported the same sole error. Strict all-target Clippy passed with the
  `team,azure-native` features enabled.
- Migrated control event and team audit `occurred_at` to `ControlTimestampV1`.
  It uses the maintained time crate for the Gregorian calendar and stores the
  leap-second fraction separately from the whole UTC second. The public v1
  schema snapshot is unchanged. The Rustal console dropped its own direct
  chrono development dependency. Other control fields still use chrono.
- Compared the production parser and serializer with chrono 0.4.45 in an
  offline guest harness over 10,976 combinations of date, clock and offset.
  Both accepted 1,743 and rejected 9,233, with identical JSON for every
  accepted input. Checked-in tests cover the old UTC wire spelling, normalized
  offsets, nanoseconds, extended-year rollover, leap-second ordering, the job
  journal's committed timestamp and a team audit timestamp from PostgreSQL.
- The backup reader uses the same timestamp contract when it checks an encrypted
  object's creation and expiry. Eight recovery unit tests and two integration
  tests passed, including backup and restore across two guest databases.
  The five control contract, four journal, one two-cell team service, 15
  ledger and 18 Rustal console tests also passed. Strict Clippy passed for
  the control package, root team targets and console. No gate receipt was issued.

- Finished the v1 control timestamp migration across project, target, finding, job, report,
  engagement, suppression, object and manifest fields. The guest's locked dependency tree for
  `scorchkit-control` contains no chrono. Other workspace packages still use it. The CLI keeps
  its UTC minute display. The console renders engagement expiry with the UTC suffix `Z`.
- The external schema digest matched the existing fixture. The team store decrypted an
  independently sealed v1 AES-GCM fixture and rejected a one-microsecond change to its creation
  time. PostgreSQL-backed triage, cell isolation and distinct-database restore passed. The guest
  ran 34 integration tests, 16 standalone control tests, 31 control service/transport/journal
  tests, 33 team unit tests and 18 console tests. Strict all-target Clippy passed for the root
  team feature and the console. The 11 database triage tests passed again after the lint fixes.
  Validation remains open pending the ordinary DIFF gate.

- Moved the v1 UTC codec into the independent `scorchkit-time` package. Control keeps its
  public timestamp alias and schema. Engagement expiry now uses the same type directly.
  The standalone policy tree contains neither chrono nor schemars. Tests exercised expiry at,
  before and after the boundary for an offset-normalized pre-epoch instant, a fractional
  timestamp and a recorded leap second. The VM passed all 78 configuration, 21 policy,
  16 control-package, five public schema/contract, five architecture, six HTTP transport,
  18 console and one PostgreSQL team-isolation tests.
- A regression reproduced an oversized Unicode risk-area key that compiled successfully and
  failed on replay. Both required keys and observed rows now check the byte limit after
  lowercasing. All 17 ledger tests passed. A separate check verified that the existing compiler
  rejects an empty coverage scope even for a succeeded run with observed rows.
- Configured the existing pre-commit hook in the guest clone. With guest PostgreSQL selected,
  pipeline doctor verified the hook and database. The first guest DIFF run reported four passed,
  ten failed and eight skipped lanes. It exposed six stale timestamp assignments across two
  read-only finding fixtures in the MCP feature and a configuration-test lint. Updated those
  fixtures and fixed the lint.
- Provisioned Gitleaks 8.30.1, typos 1.53.0, cargo-machete 0.10.1, cargo-sort 2.1.5,
  Taplo 0.10.0, Semgrep 1.188.0 and ShellCheck 0.12.0 inside the VM. The first three release
  archives and the ShellCheck archive matched published SHA-256 digests. The Cargo installs
  used locked source and the Semgrep environment passed pip dependency checks. The guest passed
  Gitleaks, local Semgrep rules, ShellCheck, dependency usage for root and console, dependency
  sorting, TOML formatting, spelling and the Codex plugin self-test after manifest formatting.

- The VM provisioning account compared the official RustSec main ref to a fresh local Git
  mirror at `8dd68b7c17215d78c6e099d5b13e1443128276df`. It also fetched the sparse registry
  rows from `index.crates.io` for every registry package in both lockfiles and verified all
  640 locked version checksums across 578 unique crate names. Two versions are now yanked in
  both files, chacha20 0.10.1 and pin-project-lite 0.2.17. The available replacements 0.10.2
  and 0.2.19 respectively have the same normal dependency names and version requirements.
  Their downloaded archives matched the official registry checksums. Lockfile updates and
  tests with the replacement versions are pending.
- A standalone guest audit could read the fresh advisory mirror with a per-invocation Git
  configuration. Its next step attempts to refresh the sparse crates.io index. cargo-audit
  0.23.0's locked tame-index 0.26.3 retries its first connection without a timeout when
  outbound TCP is blocked. This invocation is diagnostic and cannot provide successful
  audit evidence while that retry is active.

- Updated both lockfiles to chacha20 0.10.2 and pin-project-lite 0.2.19 while the standalone
  network diagnostic remained active. Checked the registry constraints of every resolved parent
  and compared normal/build dependencies, features and MSRV between old and new versions.
  Checked 589 registry versions in the root lock and 319 in the console lock against fresh
  official crates.io records. All checksums matched and none were yanked. A parsed TOML
  comparison confirmed that only the two versions and checksums changed in each lockfile.
  The resolver, build, tests and ordinary delivery gate still need to validate these lockfiles.
- Rehearsed the proposed save-and-resume transaction in a disposable guest PostgreSQL database.
  A scratch Rust client used the compiled ledger library to create and revalidate review documents
  across process exits. Two connections with the same parent revision contended for a confirmed
  PostgreSQL row lock. The winning revision committed, the stale writer received a conflict,
  and a later retry of the original write returned the existing revision. A disconnect rolled
  back the pending revision and head together. Independent project histories could share a run
  ID. A fresh reader rejected altered coverage, an unrecognized nested field, a different
  identity column and a different schema column. The database was removed after verification.
  The roadmap records acceptance cases for the future adapter, including authorization and
  reference ownership, which this isolated transaction rehearsal did not exercise.

- With operator approval, stopped the standalone audit by its verified process identity and
  confirmed it exited. The VM build account kept its outbound network block. Cargo resolved both
  updated lockfiles with `metadata --locked --offline`, selecting chacha20 0.10.2 and
  pin-project-lite 0.2.19. Both `cargo audit --no-fetch` runs completed using RustSec commit
  `8dd68b7c17215d78c6e099d5b13e1443128276df`, independently checked against upstream main.
  Both reports had zero vulnerability matches. The root report had three unmaintained warnings
  and one unsound warning. The console report had two unmaintained warnings.
- With the updated locks and guest PostgreSQL, 41 integration tests passed across the exploration
  ledger, control contract, finding triage, team recovery, team isolation and workspace
  architecture. The console check passed Clippy and all 18 tests. All-feature offline cargo-deny
  still fails on unmaintained chrono. Its bans, licenses and sources checks pass. The separate
  MCP build still has five library errors in the rmcp response and prompt adapters and four
  additional test errors. The six finding-fixture timestamp errors from the prior run are gone.
  Guest logs are in `/var/tmp/scorchkit-lock-validation.5tlr2Pdw`. No delivery receipt was issued.

- Migrated project creation/update and target registration timestamps to the shared UTC type.
  Existing PostgreSQL columns and the v1 JSON spelling are preserved. Both CLI project views and
  the CLI finding summary render UTC minutes directly from the shared value. The control project
  projection now passes stored dates through without a conversion.
- A guest regression first reproduced SQLx 0.9.1 rejecting a whole-second timestamp in text
  format with the session set to Asia/Kathmandu. The storage decoder now uses the native binary
  reader for prepared queries and explicitly reads ISO timestamps with session offsets for text
  queries. Both protocols returned identical UTC values for a BC date, a whole second and year
  10001 with microseconds. Both rejected positive and negative infinity and year 262143. A real
  project read preserved a timestamp one microsecond before the Unix epoch and the exact
  PostgreSQL epoch. Extended-year target pagination retained its one-microsecond ordering.
- With guest PostgreSQL and the locked offline graph, 55 integration tests passed across seven
  suites, plus 21 control service and three CLI adapter tests. Workspace formatting, dependency
  sorting, strict Clippy for the storage/time packages and strict Clippy for team all-targets
  passed. The separate storage/MCP all-targets build still reports five library errors and four
  additional test errors. Offline all-feature cargo-deny still rejects chrono. Its remaining
  dependents include ScorchKit root, core, executor, storage, croner and the SQLx chrono feature.
  Ticket 036 remains in validation without a delivery receipt.

- Converted the seven stored timestamps on tracked findings, scanner evidence and labeled
  analysis to the shared UTC type. The CLI and control service read finding dates directly.
  Finding and evidence cursors bind the verified stored instant. Triage still receives the
  exact first-seen time through a checked conversion.
- Reproduced a canonical finding read rejecting its own saved evidence from
  `1999-12-31T23:59:59.999999789Z`. The PostgreSQL writer truncates signed intervals from
  2000-01-01 toward zero, putting that indexed value at midnight. Unix microsecond flooring
  expected the previous microsecond. Evidence and analysis now check the exact indexed
  microsecond and preserve the nanoseconds in the original JSON. The round-trip test reads the
  finding, model provenance and evidence, then resumes from the evidence cursor. A seven-date
  table uses the actual SQLx writer, including leap seconds and year 10001. In every case the
  stored value passed and both adjacent microseconds failed.
- The isolated VM passed 40 storage, 21 control-service, three CLI adapter, one shared-time and
  55 integration tests. The storage time conversion rejects native conversion of a leap second
  and preserves nanoseconds for ordinary instants. Workspace formatting and strict Clippy
  passed for the team build and storage/time packages. The separate MCP build still reports
  five rmcp library errors and four test errors. Offline all-feature cargo-deny still rejects
  chrono. The delivery gate has no receipt.

- Exercised the authenticated evidence reader using two independent team project databases.
  Two scans in one project and one scan in the other produced three distinct observations
  with the same evidence identity. Pagination returned the exact source scans and original
  collection times. A foreign finding returned NotFound, a foreign continuation cursor returned
  InvalidRequest and a mismatched engagement returned PrincipalBindingMismatch. Recorded the
  exact-observation binding and the standalone schema's missing engagement association in the
  persistence acceptance criteria. This qualifies the evidence reader used by a future adapter.
- Reproduced the ordinary JSON decoder silently erasing an unknown field at the root of a
  review. The v1 record types now reject unknown fields, including nested node envelopes,
  transition records, evidence references and derived fields. An external regression table
  checks eleven positions. The existing serialization and stable identity tests still pass.
- Added the pure Rust `validate_history_since` check for two reviews of the same run. It
  validates both snapshots before comparing histories. The prior hypothesis identity, question,
  goal, reasons and proof references survive. Removed/retyped hypotheses, edited decisions and
  truncated history fail. Repeated snapshots and evidence-backed reopenings pass.
- A disposable guest database held the prior review as JSONB. A fresh Rust process checked the
  candidate against the locked head using the current core library. Replacing the old reason
  and removing the entire hypothesis each returned History and rolled back, leaving one
  revision and the same head. Appending a reopening committed revision two. A new connection
  and process read and validated both revisions. The scratch database was removed.
- The isolated VM passed 57 tests across seven suites with the database enabled. Formatting
  and strict Clippy passed for the core package and team build. The pipeline remains in
  validation without a matching delivery receipt.

- Migrated the remaining public storage timestamps to `scorchkit_time::UtcTimestamp`,
  including triage, scan history, stored paths and schedule metadata. The isolated package's
  locked dependency tree no longer contains chrono. The root lockfile lost only its direct
  chrono edge under scorchkit-storage. The console's locked resolver still passes.
- Database tests exercised required and optional times over both PostgreSQL protocols.
  An absent optional time survived as NULL. Infinity, negative infinity and an out-of-range
  year produced column errors. A pre-2000 transition with a submicrosecond source time survived
  a save and reload, while changing its indexed time by one microsecond failed the read.
  Suppression replay preserved original expiry and review times, including the verdict one
  nanosecond before the cutoff and at the cutoff.
- In the Linux VM, 106 distinct tests passed across ledger, control, storage, triage, project
  CLI, schedule JSON, team and architecture checks, with PostgreSQL enabled. Workspace formatting
  and strict team and standalone storage Clippy passed. Offline audit reported zero vulnerability
  matches and four warnings in its cached database. All-feature offline deny still rejects chrono
  in the wider graph. The storage/MCP build still reports the five rmcp library errors and four
  additional test errors. There is no matching delivery receipt.

- Added `ExplorationLedger::from_document` to restore the original JSON value together with
  its recorded schema and digest. Three altered documents (explicit empty proof, null prior
  state and null reason) decoded to the original Rust value. The new entry point rejected all
  three. It also rejected removed or replaced evidence, changed coverage, reordered nodes,
  eleven unknown-field placements, and an invented digest present in both the column and JSON.
- In a disposable guest database, one Rust process produced a review and exited. Four fresh
  readers used the core restore entry point against independently read JSONB and columns.
  The original restored. An added empty proof field, changed digest column and changed schema
  column returned NonCanonical, Identity and Schema respectively. The database was removed.
  A permanent PostgreSQL regression exercises JSONB conversion and explicit empty proof.
- The VM passed 60 tests across the ledger, storage, control, triage, recovery, team isolation
  and architecture suites with PostgreSQL enabled. Strict core and team Clippy and workspace
  formatting passed. The production store and application entry points remain follow-on work.

- Switched scan history, evidence, analysis, triage and stored path history to the native SQLx
  time writer. Compared PostgreSQL's binary `timestamptz_send` output for old and new bindings
  on 12 inputs. Pre-epoch fractions, offset input, leap seconds, year zero, BC and extended
  years through 262142 matched. The tested storage projections still reject either adjacent
  microsecond. A finding write on an unfinished scan used its start time. After injecting an
  out-of-range completion date, the next write failed with a database error and added no finding.
- Removed direct chrono use from the team service, encrypted object store and recovery module.
  The Rust recovery input and object retention cutoff use `ControlTimestampV1`. Both the
  encrypted envelope and its database row use the same creation microsecond. A one-microsecond
  change to the indexed expiry failed the authenticated read. Restoring that microsecond let the
  same reader open the object again. The fixed v1 archive also still decrypted.
- A manifest with a fractional leap second retained its JSON timestamp on reopen. Changing it by
  one nanosecond failed verification. With a fixed clock, the five-minute manifest allowance
  accepted the exact cutoff and rejected the following nanosecond. The guest passed 34 team unit,
  40 storage unit and 60 integration tests. Workspace formatting and strict all-target team Clippy
  passed. The wider workspace still fails all-feature dependency advisory checks on chrono and
  the MCP build still reports five library errors and four additional test errors.

- A failing regression reproduced an old citation reopening a closed question. The compiler
  now tracks the typed proof identities already cited by each question, in decision sequence.
  Reopening requires at least one newly cited proof record. Closing can cite an earlier record.
  The rule also applies to restored reviews and comparisons with the last accepted revision.
- Tests cover a citation from the initial decision, one from an earlier reopening, a normalized
  repeat, new interpretation alongside an old citation, a mix of old and new proof, and distinct
  typed records with the same label. A well-formed stale reopening with a recomputed digest
  returned History on restore. Its original closed review still passed.
- With PostgreSQL enabled the isolated VM passed 62 distinct tests across seven suites,
  including all 22 ledger tests. Workspace formatting and strict core and team Clippy passed.

- Exercised the existing team report routes with two real `scorchkit team-api` processes
  in the isolated VM. The operator uploaded a paused review containing an open question,
  its original reason and a coverage gap. After the writer process exited, a reader in the
  same cell retrieved identical bytes and restored the canonical ledger using its original
  schema and identity. A different cell received the same status and body as a missing object.
  Repeating the upload with a fresh request ID returned identical object metadata.
- Documented how a host can archive a single review by object ID using the existing service.
  This path is subject to report expiry and quotas. Selection by run name, a current revision,
  concurrent edits and resolution of references remain part of the subsequent storage ticket.
  The VM passed all 62 tests across the seven focused suites with PostgreSQL enabled, as well
  as workspace formatting and strict team Clippy.

- The two-process team API test placed the disposable report's indexed creation and expiry
  in the past. The service rejected both read and duplicate upload as expired, and a database
  query confirmed that the retry preserved the deadline. Administrator retention removed one
  report. A subsequent authorized upload of identical bytes produced the same object ID with
  a fresh lifetime and returned the original review bytes. No production code changed for this
  check. All 62 focused tests, strict team Clippy and workspace formatting passed in the VM.
- Created the candidate intake for named review revisions, including recovery after a lost
  acknowledgement, competing edits, evidence ownership and the effect of an expired backing
  archive being recreated. TICKET-036 remains the sole active pipeline.

- Removed SQLx’s chrono feature from both root dependency declarations. The production job,
  webhook and schedule timestamp bindings use the same PostgreSQL projection as review evidence.
  Before retiring the dev feature, the previous SQLx 0.9.1 writer supplied 12 signed wire values
  read with PostgreSQL’s `timestamptz_send`. The permanent regression compares the new bytes
  against those values, including fractional leap seconds, dates on both sides of the database
  epoch, offset-equivalent inputs and extended years. All 12 matched in the VM.
- The locked offline team build passed strict all-target Clippy and workspace formatting. With
  PostgreSQL enabled, 40 storage library tests and 33 integrations passed across triage, release
  upgrade, storage, recovery and the team API. The console's locked resolver also passed.
  Compared with the preceding root lockfile, only four SQLx-to-chrono edges were removed.
  The updated root Cargo.lock SHA-256 is
  `59321bafdf6a7455bb1476198f3683c26e64a99378b86bb0906582dcb47fdbfb`.
  The all-feature reverse tree now lists croner 3.0.1, the root, core and executor. The offline
  all-feature deny run still reports RUSTSEC-2026-0543 for chrono 0.4.45. Bans, licenses and
  sources passed.

- Reproduced a review integrity bug in the public Rust API. Removing one unexamined coverage
  requirement from a paused review let a subsequent revision report complete. The regression
  failed before the fix because the revision comparison returned success.
- The comparison now retains every declared surface and risk-area pair across revisions. A new
  pair can be added, and a pair can be resolved through a reasoned non-applicability decision.
  Dropping a pair or substituting a different risk on the same surface returns `Coverage`.
  The isolated VM passed 23 review tests, 16 storage integrations and the two-cell team API
  test with PostgreSQL enabled. Workspace formatting and strict all-target team Clippy passed.

- Reproduced ambiguous archive restoration. A JSON report with two schema values passed the
  documented value-first restore path when its final field matched the expected review.
  `ExplorationLedger::from_json_bytes` now checks the original field tokens as well as the
  canonical document and its separately recorded metadata. The regression covers repeated
  schema, node kind, record, sequence, reason and proof identity fields, including an escaped
  key. Valid pretty-printed JSON still reopens. The two-process team API test verifies the
  report byte digest and calls the byte reader on the downloaded report.
- PostgreSQL converted a review with conflicting statements into the same JSONB as a valid
  review. The byte reader rejected the original ambiguous input. The VM passed all 24 review,
  16 storage and one team API tests with PostgreSQL enabled. Formatting and strict all-target
  team Clippy passed.

- Captured 12 v1 identifier results for three record families against chrono 0.4.45. A leap
  second and the following normal second with the same fraction produce identical triage IDs
  for the same decision fields. They produce different model-analysis and verification IDs.
  The regression also covers a negative epoch fraction and an offset in an extended year.
- Added a PostgreSQL replay case through the ordinary suppression writer. It rejected a
  one-nanosecond change that preserved the original suppression ID and indexed time, and the
  control read returned the original decision. The VM passed 273 core unit tests, one identity
  regression, four doctests, 24 review tests and 11 triage tests.
- Recorded the migration order and compatibility evidence for the remaining chrono paths in
  [the timestamp maintenance intake](../../intake/INTAKE-timestamp-compatibility.md). The
  captured values predate changes to the core public record types.

- Migrated the public `ModelAnalysisProvenance.created_at` and `AgentAnalysisRecord.created_at`
  fields and their constructors to `UtcTimestamp`. The service reads the clock and passes
  the instant into core. Report fixtures and storage callers use the shared type. Rust callers
  with an existing chrono value can convert its seconds and nanoseconds before construction.
  The root lockfile gained only the core-to-time edge.
- All 12 previously captured identifier results matched after the migration. PostgreSQL's
  canonical finding read restored both copies of the analysis timestamp, including the full
  fractional leap second, while the indexed time folded into the next second. A pre-2000
  fractional record also passed. The isolated VM passed the 278 core checks, 59 team-feature
  integration tests, 40 storage tests, 15 model-service tests and 45 report tests. The two
  public model tests also passed with default features. Workspace formatting, strict all-target
  team Clippy and the console's locked resolver passed. The MCP build still reports the five
  library errors and four additional test errors. The all-feature tree still resolves chrono
  through the root, core, executor and croner.

- Finding transitions, suppressions and correlation records use the shared UTC type for
  creation, storage and control reads. A compiled copy of the previous core writer using
  chrono supplied two additional reference IDs. All 14 historical identifiers matched.
  The PostgreSQL regression stored a review deadline during a fractional leap second and
  an expiry in the following second. The two deadlines shared an indexed microsecond.
  The control read recovered both timestamps and the suppression ended at the earlier one.
- After correcting three test lints, the isolated VM passed workspace formatting, strict
  all-target team Clippy, the default binary build check and all 412 focused tests with
  PostgreSQL enabled. The suites covered core and shared time, the exploration ledger,
  triage, storage, control, release upgrades and the team API. The separate team/MCP build
  still reported five library errors and four additional test errors in the SDK adapters.
  The offline dependency check still rejected chrono 0.4.45 as unmaintained under
  RUSTSEC-2026-0543. Its bans, licenses and source checks passed.

- Migrated the provider snapshot, cache manifest, refresh request and SBOM provenance dates to
  the shared timestamp. The MCP request adapter still uses its strict RFC 3339 input parser.
  The pre-migration cache writer and the migrated writer produced the same SHA-256 for the
  fixture with an upstream leap second and a nanosecond check time. Reopening the manifest
  preserved both dates. The store accepted the final fractional second before its freshness
  limit and reported stale at the first full second over the limit.
- Compared 38,808 signed whole-second cache ages against chrono 0.4.45, including both ends
  of its supported year range and leap-second records on either side of midnight. All matched.
  Previously saved SBOM JSON round-tripped with both pre-epoch nanoseconds and a leap second.
  The isolated VM passed 281 core/time checks, 67 supply-chain tests, and 41 review, storage
  and team API tests with PostgreSQL enabled. Formatting, strict all-target team Clippy and
  the default binary build check passed. The separate MCP build still reported five library
  errors and four further test errors. The all-feature offline dependency check still rejected
  chrono under RUSTSEC-2026-0543.

- Migrated finding, scanner provenance, verification attempt and path transition timestamps.
  Captured the previous finding and evidence IDs by importing a legacy finding, and two
  previous transition IDs by saving an initial path and recording a negative decision. All
  four matched after migration, as did the 14 earlier reference values. Reading legacy JSON
  and reopening the upgraded document retained pre-epoch nanoseconds and fractional leap
  seconds in the finding, scanner provenance and evidence. The previous 12 PostgreSQL wire
  values still matched for scan and observation timestamps.
- A live PostgreSQL regression recorded an observation at 23:59:60.900000001Z and a decision
  in the following second at 00:00:00.100000001Z. Reading the saved history failed with
  `History` because the indexed times sorted in reverse. The reader now uses the canonical
  sequence and checks the complete set of child records in a repeatable-read transaction.
  Writers check the same records under the path lock and require the stored sequence to be a
  prefix of the update. This uses the existing schema and records.
- The regression now reopens the original history. Replaying a different order for two
  otherwise valid same-instant decisions failed and retained the original. Missing or changed
  child identity, schema, JSON or indexed time failed both read and replay.
  The isolated VM passed 282 core/time checks, 64 integration tests with PostgreSQL enabled,
  40 storage tests, 75 static-analysis adapter tests and six import tests. Formatting, strict
  all-target team Clippy and the default binary build check passed. The separate MCP build
  still reported five library errors and four further test errors. The all-feature dependency
  check still rejected chrono under RUSTSEC-2026-0543.

- Retired chrono from the core crate, including the test targets. Scan results and scenario
  outcomes carry the shared timestamp through the report writers and storage functions.
  Saved checkpoints retain their original start and update times. The core lockfile entry
  lost its single chrono edge. The locked all-features core tree, including build and dev
  dependencies, contains no chrono. The wider tree still resolves it through the root
  package, executor and croner.
- Before migration the original terminal, SARIF and PDF report implementations passed the
  new archive fixtures. After migration the same fixtures passed, including a fractional
  leap second with an offset crossing the year boundary. An independent guest comparison
  against chrono 0.4.45 matched 351 dates in the canonical JSON, explicit-offset and human
  display formats and 123,201 signed intervals at nanosecond and millisecond precision.
  The PostgreSQL scan round-trip and the historical checkpoint read passed.
- The isolated VM passed 484 focused checks across core and shared time, reports, project
  CLI, checkpoints, supply-chain cache, storage, review and team integrations. Formatting,
  strict team Clippy, default binary checks and the console's locked resolver passed.
  The separate MCP build still reported five library errors and four additional test errors.
  The all-feature dependency check still rejected chrono 0.4.45 under RUSTSEC-2026-0543.

- Signed catalog validity, approval history, HAR imports and upstream advisory date input use
  the shared RFC 3339 parser. The archive reader still accepts historical spellings such as
  compact offsets. A signed catalog with a compact offset failed at the validity check. The
  old and new implementations both passed the signed fixture at the opening instant and one
  nanosecond before expiry, and rejected it immediately before opening and exactly at expiry.
  The fixture starts during a fractional leap second.
- An independent comparison against chrono 0.4.45 in the guest checked 45,360 input strings.
  Both readers accepted the same 864 and returned the same Unix seconds and nanoseconds.
  For the NVD update cursor, seven output dates matched, including the last supported second
  and the epoch fallback. Collection review and inventory update dates also use shared time.
- The VM passed 124 focused tests across shared time, signed catalogs, collections, HAR
  import, inventory, NVD fixtures, review, storage and the team API. The NVD live-network
  smoke test remained ignored. PostgreSQL was enabled for the integration tests. Formatting,
  strict workspace Clippy with team and infra enabled, and the default binary check passed.
  The team/MCP build still had five library errors and four additional test errors, so its
  upstream date adapter could not be verified end to end. The offline advisory check still
  rejected chrono through the root, executor and croner. No delivery receipt was issued.

- Migrated webhook delivery and audit timestamps, store clock parameters, and retry and
  lease deadlines to shared UTC time. The PostgreSQL index bindings retain their existing
  projection. The same fixture passed before and after migration. It restored a fractional
  leap second from the delivery and audit history, then checked each cutoff at the preceding
  indexed microsecond and at equality. A separate process using the previous webhook source
  wrote three delivery revisions and their audit events. The new reader reproduced all
  2,432 JSON bytes, including a pre-epoch nanosecond and the lease calculated from a leap second.
- Compared 48,384 signed timestamp shifts against chrono in the VM. All matched, including
  2,432 results outside the v1 range. The VM passed 75 focused tests across executor, shared
  time, webhook service, review, PostgreSQL storage, team, release upgrade and recovery.
  Formatting, strict workspace team Clippy, the default binary check and the console's locked
  resolver passed. The offline advisory check still rejected chrono through the root, executor
  and croner. The separate team/MCP build still reported five library errors and four additional
  test errors. Validation remains open.

- Migrated job records, revision audits, lease deadlines and store cutoffs to shared UTC
  time. Control views and journal events now carry the saved dates directly. An independent
  run of the old binary wrote four job revisions and four audit events to a disposable guest
  PostgreSQL database. The migrated reader restored all JSON fields, revision and audit
  links, and successor lineage. Both versions included a job at its exact indexed lease
  deadline and excluded it one microsecond earlier.
- Retired chrono from the executor. Confined the root chrono dependency to storage and
  removed the redundant croner development dependency. The default root dependency tree
  across all Cargo targets, including build and test dependencies, contains neither crate.
  The default offline advisory, ban, license and source checks passed. Storage still
  resolves chrono directly and through croner 3.0.1. The all-feature advisory check
  still rejects it. In the guest a local certificate's calculated days to expiry matched
  the OpenSSL expiry date.
- The VM passed 94 focused checks, including the PostgreSQL upgrade and restore suites,
  job storage, control journal, review, team API, certificate and token expiry, and the
  exact workspace dependency contract. Formatting, strict default and team Clippy, default
  binary checks, the storage schedule test build and the console's locked resolver passed.
  The team/MCP build still reported five library errors and four additional test errors.
  With Cargo idle, reclaimed 15.7 GiB from stale root-crate incremental caches in the guest.

- Compared the locked croner 3.0.1 calendar with the Jiff backends of 4.0.3 and 5.0.1
  in the offline build account. The guest provisioning account fetched both candidate
  archives and verified their SHA-256 against the cached registry records. The test
  database initially had zero saved schedules. The corpus used repository examples and
  synthetic expressions spanning calendar fields, weekday names, month ends, stepped
  ranges, expired years, and exact and fractional boundaries.
- For 104 expressions at ten UTC instants, default parsing gave 340 different public
  results for 4.0.3 and 368 for 5.0.1. Allowing the old shorthand for stepped ranges
  reduced those counts to 299 and 327. In that mode 4.0.3 changed 290 fractional instants
  and produced nine dates where v1 had none. Version 5.0.1 changed 270 fractional instants,
  lost 48 dates and supplied nine new ones. The public comparison counts an invalid
  expression and an exhausted calendar as the same absent date. The comparison harness,
  lockfile and results are in `/tmp/scorchkit-calendar-check.kwNTtJ` in the guest.
- Kept the existing storage calendar. Added fixed v1 expected results to the public calendar
  tests and reopened a disabled legacy PostgreSQL row through the ordinary storage reader.
  It retained its fractional midnight deadline and absent engagement snapshot. Formatting,
  strict workspace team Clippy and 51 calendar, PostgreSQL storage and review tests passed.

- Reproduced two inconsistent reviews through the public ledger API. A candidate kept a
  question and its owning goal ID while substituting a different objective. Separately,
  a snapshot kept the required parent edge and also attributed the question to another goal.
  Both regression tests failed before the repair. Revision comparison now checks the owning
  goal statement, allowing its state and proof to change. Structural validation checks the
  exact owner or producer named by each hypothesis, intent, fact and finding reference.
- Verified all four competing-parent cases on compilation and on restored bytes with
  recomputed digests. A fact can still support a second question. The two-process team API
  fixture loaded the original report after restart, resumed its review, and rejected an edit
  that replaced the goal statement. The core, review, storage and team suites passed 329
  checks in the VM with PostgreSQL enabled for the integration tests.

- A reviewer can now start an edit with `begin_revision` on a verified snapshot and
  call `finish` to compare it with that snapshot before accepting it. The external
  contract test consumes the original input, reopens the serialized review and checks
  an unchanged edit, a resume, a rewritten decision and a dropped coverage key.
  Invalid digests, derived coverage and ready lists also fail when starting an edit.
- The team fixture restarted the service, rebuilt the revision from downloaded bytes,
  stored it under a second object ID and independently fetched both versions. The revision
  remained readable when the original expired. The first extended run left an extra report
  in the shared quota fixture. Expiring both test reports through retention restored the
  fixture's expected capacity and preserved its count and byte-limit assertions.
- The guest passed 330 tests across core, exploration, PostgreSQL storage and the team
  service. Workspace formatting, strict team-feature Clippy and the default binary build
  check passed. Both commands in the operator guide ran in the isolated guest. The
  all-feature offline dependency check again rejected chrono under RUSTSEC-2026-0543.
  The MCP build errors recorded above and the delivery receipt remain outstanding.

- Ran the ordinary DIFF gate inside the guest. The guest and Mac had the same HEAD
  (`3296ac2`) and identical paths and content hashes for all 1,051 present Git-listed
  files before the run. Gates 1 and 7–14 passed, including ShellCheck, Gitleaks and
  Semgrep. The MCP adapter prevented gates 2–4 from building. Gates 5–6 failed while
  fetching advisories from the isolated account. The gate skipped lanes 15–22 and exited
  red with 9 passes, 5 failures and 8 skips.
- The guest provisioning account fetched RustSec `main`. Verified the repository with
  `git fsck --strict`, checked the commit against upstream, and fast-forwarded both
  clean worker caches via a Git bundle to `7720381ba9643c278c87f0a39c94c5e129d1522d`.
  Offline audit reported zero vulnerability matches in each lockfile, with informational
  warnings. All-feature cargo-deny continued to reject unmaintained chrono. Bans, licenses
  and sources passed. These checks ran independently of the failed gate.
- A separate transport experiment used a temporary Git configuration and the verified
  local RustSec mirror. The isolated user resolved the official advisory URL to the
  expected commit. The stock audit also refreshes the crates.io index to check for
  withdrawn packages. The worker cannot reach that index. In the installed
  `tame-index` 0.26.3, the first index request runs outside the per-package timeout
  and retries connection errors in a loop. An advisory mirror alone is insufficient
  for this check. The experiment supplied no release evidence.
- Installed cargo-nextest 0.9.152 and cargo-llvm-cov 0.9.3 from digest-verified upstream
  Linux ARM64 binaries. Built cargo-mutants 27.1.0 offline as the unprivileged guest
  user from its checksum-verified crate and locked vendor tree. The mutation inventory
  listed 13,520 candidates across 341 files. Nextest passed all four timestamp tests.
  LLVM coverage measured 203 of the package's 244 lines. The guest had about 13 GiB of
  free disk after validation. Two mutation workers need 48 GiB of scratch. Node.js and
  ChromeDriver are still absent. The Mac received no new executables.

- The provisioning account checked both lockfiles against official crates.io index
  commit `e96dbbaf720e6e4b6d00a6574cc428d64d14ff5d`. It retrieved the entries for
  578 crate names from that immutable revision. All 640 distinct locked registry
  versions existed, their checksums matched, and none was marked as withdrawn.
  The build account independently compared its cached index values with those
  records and hashed all 640 local crate archives (102,001,584 bytes). There were
  no missing archives, checksum mismatches or withdrawal-status differences.
  The guest verification summary is
  `/var/tmp/scorchkit-registry-snapshot.3h8uD2Gx/verified.json`.
  This verifies the inputs for the recorded lockfiles at that index revision.
  The ordinary release gate still requires a successful run.

- Stopped the identified registry diagnostic when the owner asked to proceed. Verified its
  executable and isolated scope before termination. The process exited and released Cargo.
- Provisioned Node.js 22.23.5 from the checksum-verified Linux ARM64 binary and Canonical's
  Chromium and ChromeDriver 158.0.8127.88 in the VM. The unprivileged worker now starts in
  a systemd login session for Snap confinement. Checked its identity, offline Cargo setting,
  source path, login bus, stdin and exit-status propagation. Rebuilt the console against the
  pinned Rustal checkout. Both interfaces passed interaction, rendering and CSS checks.
- Refreshed registry metadata for all 640 locked versions and verified the archives before
  serving them on loopback. The stock root and console audits read all 578 crate entries.
  With the mirror configured for Cargo, the unmodified DIFF gate passed gates 5 and 6. Overall
  it passed 11, failed 3 and skipped 8. The MCP adapter blocked the Clippy matrix, all-feature
  tests and rustdoc. Default cargo-deny passed. The separately verified all-feature chrono
  advisory remains relevant. The VM launcher and operator command are in the development guide.
- Reclaimed 39.6 GiB of generated incremental compiler state while Cargo was idle to restore
  mutation scratch capacity. Linked binaries, source files and database records were retained.

- Checked DIFF selection before the redaction repair. The runner selected 750 changed-source
  mutations, including 212 in the untracked exploration ledger. This was an inventory run.
- Reproduced three failures through the public ledger API. Folding a separator in review
  text or lowercasing a Unicode risk label could expose a synthetic credential in the saved
  snapshot. A multiline header and a lowercase masking marker also made a compiled snapshot
  fail its own identity check. The ledger now applies redaction after those transformations
  and the shared text redactor recognizes the complete marker regardless of ASCII case.
- The VM passed 333 core, review, PostgreSQL storage and team tests, workspace formatting
  and strict team-feature Clippy. A saved earlier binary produced two reports, including one
  with a masked credential. The repaired reader reopened both from their original bytes and
  IDs. Finishing an unchanged revision preserved both reports exactly.

### December 5 MCP prerequisite

- The owner authorized expanding the repair scope. The three saved-evidence prompt builders
  now live in the MCP package, where production code and tests use the same rmcp 3.12.1
  types. Scan comparison requires supporting evidence before describing a finding as fixed.
- Ran `cargo fmt --all -- --check`, `cargo test --offline --locked -p scorchkit-mcp`
  (10 passed), and `cargo clippy --offline --locked -p scorchkit-mcp --all-targets -- -D warnings`
  in the Linux VM. All succeeded.
- Rechecked `cargo check --offline --locked -p scorchkit --features mcp --lib` in the VM.
  The shared adapter still fails with five SDK errors in the general tool replies,
  operational prompts, prompt listing, and prompt response handler. No validation receipt.
  [Repair scope and acceptance](../../intake/INTAKE-mcp-sdk-review.md).

### December 5 evidence identifier validation

- Reproduced a credential assignment passing as an evidence reference through the public
  revision API. The ASCII alphabet allowed the colon. Compilation and restoration now
  reject an ID the shared redactor would change. The regression covers a saved
  document with an independently recomputed digest, and an ordinary namespaced ID.
- The VM passed workspace formatting, 31 ledger tests, 281 core tests including integration
  and documentation tests, and strict all-target Clippy for the core crate. Rebuilt the
  public reader against the new core library and reopened two previously archived reviews
  using their original bytes and IDs. Finishing an unchanged revision preserved both.
- The initial post-fix Cargo invocation reused the old test binary. The source copy retained
  its edit time from before the baseline build finished. Confirmed the guest file digest,
  refreshed its timestamp, and verified Cargo recompiled the core crate before recording
  the passing results above.

### December 5 agent host and prompt discovery

- The owner confirmed that the agent host drives ScorchKit. Retain the MCP command surface.
  The saved investigation record and the host that drives the workflow have separate roles.
- The prompt-list handler uses the locked SDK's complete-list constructor. Compared empty
  and populated serialized lists in the VM. Both preserved the prompt order, emitted
  `resultType: complete`, and omitted pagination and cache fields. Workspace formatting passed.
- Rebuilt the root MCP library with `cargo check --offline --locked -p scorchkit --features
  mcp --lib`. Four diagnostics remain in the common tool replies and operational prompt
  adapter. Prompt discovery has no remaining compiler diagnostic. End-to-end agent operation
  and the release receipt remain unverified.

### December 5 source-scan authorization

- Tracing `scan_code` found a preflight metadata check before authorization. With no
  configured engagement, a missing path got a filesystem error and an existing path got
  a policy denial. Reproduced that difference in the engine before the repair.
- The engine checks for an engagement before canonicalizing the source path. The CLI and
  MCP use that same entry point. Code-scan and external-tool permissions still apply
  to the resolved path. A configured, authorized caller still gets the invalid-target error
  for a missing path. This change covers the no-engagement case.
- The isolated VM passed all 25 facade tests, the CLI denial test for existing and missing
  paths, and the SAST contract test that records 22 tool invocations. Formatting and strict
  default CLI/library Clippy passed. The matching MCP regression is present but cannot run
  until the shared adapter builds. Its compile check still reports four SDK errors.

### Goal history and delivery sequence

- Issued the remaining roadmap as one active ticket and five queued candidates.
  The owner requested execution in dependency order.
- Reproduced an objective rewrite before a goal had its first hypothesis. Independent
  revision comparison returned success on the baseline. The common history check now
  preserves every previously recorded goal's ID, node kind, and objective. Proof and
  follow-up goals remain editable under the ledger rules.
- The Linux VM passed 32 exploration integration tests, 281 core tests including
  integration tests and doctests, workspace formatting, and strict Clippy for the ledger
  integration target. Both independent comparison and revision finishing reject
  deletion, rewriting, and node-kind replacement.

### Prompt compatibility and release verification

- Ran the normal DIFF gate on the goal-history repair before syncing the prompt changes.
  Eleven checks passed, three MCP-dependent checks failed, and eight dependent checks
  skipped. No receipt was issued.
- Updated the two assessment intake templates and the SDK response used by the server's
  prompt handler. All five names and required arguments remain available. Assessment
  intake now asks for the objective, scope, and recorded coverage. Finding investigation
  asks for the observation, affected revision, and verification evidence. These templates
  guide the host and do not enforce workflow state.
- The isolated VM passed 11 MCP package tests, strict all-target Clippy for that package,
  and workspace formatting. Rebuilt the core reader and reopened both historical review
  fixtures from their original bytes and IDs. Finishing an unchanged edit reproduced
  each original review.
- On the updated tree the root MCP library build reports two remaining diagnostics in
  the shared tool-result adapter. The full agent connection and delivery remain unverified.

### Verified task binding

- Local and remote MCP use the same tool router and result adapter. The source-review
  readiness check cannot be satisfied by compiling that shared adapter alone.
- Added the versioned investigation run document as a prerequisite under 036. The
  document names the primary goal, objective, task, target, engagement, completion
  criteria, review kind, source revision where applicable, and current v1 ledger digest.
  The ledger wire format and identity inputs are unchanged.
- The new public tests cover separately stored digests, changed task fields, forged
  objectives, changed review kinds or source revisions, invalid goals, duplicate fields,
  the document byte ceiling, stale parents, immutable goal history and redaction.
- Inside the isolated VM, 35 ledger tests and 281 core tests passed. Workspace formatting,
  strict all-target core Clippy and strict ledger integration Clippy passed. A separate
  writer and reader process used the new Rust API against a historical ledger fixture.
  The reader recovered the original task and reproduced its digest after an unchanged edit.
- No live permission or dispatch claim is made by the run document. Host resolution,
  current grants, persistence by name, and the managed workflow remain queued. The MCP
  tool adapter still blocks the root release.

### Approved MCP client migration

The owner approved retiring direct launch on local stdio and authenticated HTTP for existing clients. Both discovery and execution use the same published list. The SDK adapter returns completed results with the original text and structured envelope. The saved-run review verifies supplied records without looking up project data or starting a job. Local and remote wire tests exercise direct calls to removed tools. The Linux VM compiled the root MCP library and test targets against the locked SDK.

The focused VM run passed 27 MCP tests, including the spawned stdio binary, a real HTTP listener, principal isolation, refusal before discovery, zero target requests on denial, workbench negotiation and a digest-checked saved-run review. Strict MCP all-target Clippy passed. The initial DIFF run passed 12 lanes, failed lint and the all-features test lane, and skipped 8 dependent lanes. Stdio warning diagnostics now go to stderr. The rejected-session test checks the locked SDK's HTTP 400 response, the absence of a session header, and recovery of the sole session slot.

The corrected tree matched the guest checkout across 1,059 files. Its DIFF gate passed 20 lanes, failed coverage and skipped mutation. The all-features lane passed 2,391 tests with 10 ignored. The strict runner passed 2,359 tests. Browser, PostgreSQL and CLI/MCP contract lanes passed. Guest kernel logs confirmed an out-of-memory kill of the coverage linker. The VM had 10 GiB free at the end of the run.

The serial coverage rerun measured 86.28% line coverage against the 62% floor. The owner approved expanding VM scratch space. A sparse 64 GiB virtual disk on the external volume mounts at `/mnt/buildtmp`. The unprivileged build account verified executable scratch access, and the guest has no host file share. Mutation targeting selected that disk and its two default workers. The guest validation launcher now limits Cargo to one build job for the release gate.

The next DIFF gate passed 21 of 22 checks, including coverage at 86.28%. Mutation discovery selected 809 changes on the new scratch disk. The original, unmutated build failed before any mutation ran, and the guest kernel recorded an out-of-memory kill of the linker. Cargo-mutants 27.1.0 enables its own CPU-sized jobserver by default. The runner now disables that second jobserver so each worker's existing Cargo build limit applies. The guest also has 8 GiB of swap on the scratch disk, leaving 55 GiB available for the two workers. The mutation runner self-test passed.

In the subsequent validation run, the quality-gate contract rejected the placement of the jobserver option because it interrupted the canonical `cargo mutants --workspace` invocation. Moved the option after the workspace selection. The existing contract test binary reads the runner from disk. All four of its tests, ShellCheck, and the mutation runner self-test passed in the VM with the corrected script. Separately, three fresh stdio server processes reviewed historical ledger fixtures. Two returned the same bound goal and progress, and the third rejected a substituted valid snapshot.

On a disposable four-dependency Rust fixture inside the VM, the default cargo-mutants jobserver started four dependency compilers concurrently despite the one-job Cargo setting. With the corrected invocation, the measured peak was one. Both fixture mutation runs completed successfully. This verifies the worker limit independently of the full ScorchKit baseline.

On 2026-12-05 the owner stopped validation and retired unit tests and mutation testing from the repository and developer systems. The interrupted gate produced no delivery receipt. Use Just recipes for future checks. Integration, browser, database, security and delivery checks remain in scope.

The owner resumed the ticket with agent-run functional acceptance. In the isolated VM, the all-feature build ran `cargo test --all-features --locked --test mcp_tools functional_reopen_saved_review_after_server_restart -- --exact`. One case passed, with zero failed or ignored. The client saved a local finding-review record, launched two independent `scorchkit serve` processes in sequence, and supplied the original record to each. Both returned the original run ID, digest, goal, completion criteria, and incomplete coverage, then rejected a changed digest. Both processes exited successfully.

A separate operator-driven JSON-RPC session against the freshly built binary initialized the server, listed 22 tools, checked the published saved-run review tool, and submitted a request for the retired scan operation with empty arguments. The process returned `-32602 tool not found`. A malformed evidence import returned an error with no result. A subsequent inventory request on the same connection returned the original catalog, and closing stdin exited cleanly.

The narrower `just functional` recipe also passed with only the MCP feature enabled. It executed one real-process case with zero failures or ignored cases. The pipeline, pre-commit receipt and gate configuration self-checks passed separately.

The first delivery run after functional acceptance failed three checks. Clippy flagged a subprocess startup panic in the test helper. The architecture check expected removed test-only constructors in two production contexts. Taplo rejected the exclusion-list formatting in `typos.toml`. The process helper now returns its I/O error. The architecture check requires the actual four production constructors to be crate-private and rejects a public `new`. Taplo formatted the TOML file.

In the isolated VM, strict all-feature Clippy passed for both affected integration targets, all five workspace architecture checks passed, and `just functional` reopened and verified the saved evidence through both fresh processes. Taplo and the spelling check passed. A separate agent-run loopback HTTP session with an empty engagement policy confirmed that missing bearer credentials returned 401, a valid session could discover the evidence review operation, and a retired launch request returned -32602.

The second functional-only VM delivery run completed 19 of 20 checks successfully. All 11 lint configurations passed. The 35 workspace integration targets reported 366 passed and six explicitly ignored external-runtime or network cases. All five console HTTP cases passed. Browser interactions, rendering, CSS checks, PostgreSQL and CLI/MCP contracts passed. Integration-only line coverage measured 26,487 of 61,200 lines (43.28%). The current 62% requirement calls for 37,944 covered lines on that tree. The core exploration ledger covered 759 of 785 lines (96.69%) and the run binding covered 77 of 78 lines (98.72%). Gate 15 evaluates the whole repository. It failed and the gate issued no receipt.

For the authenticated route, I started a real server in the VM with an empty set of engagement grants and no database. An independent HTTP client submitted a saved source-review document. I expected the original revision and one unexamined requirement, rejection of a changed objective even with a recomputed digest, and a successful reread of the original. The server returned all three outcomes. The repeatable `just functional` check now also starts a remote-mode loopback server and verifies unauthenticated denial, an authenticated session, document reopening, rejection of a substituted objective and reread in that session. Both the stdio restart and HTTP checks passed in the VM, with zero ignored cases. Strict all-feature Clippy passed on the changed MCP test target.

I repeated the independent HTTP scenario using the instrumented delivery binary. After graceful shutdown, LLVM reported 266 of 378 lines exercised in `src/mcp/remote.rs` (70.37%). The full gate had measured zero in that file. This single-process profile measures the HTTP scenario only. The repository-wide result above is from the completed gate before the new repeatable HTTP scenario.

The updated `just coverage` run in the isolated VM executed all 35 integration targets against the guest PostgreSQL database, including the new HTTP case. It reported 367 passed, zero failed and six explicitly ignored cases. The instrumented integration suite covered 266 of 378 HTTP transport lines (70.37%) and 26,877 of 61,200 repository lines (43.92%). The 62% delivery requirement is 37,944 lines, leaving 11,067. The recipe exited 1 on coverage.

Coverage scope check: the LLVM table accounts for all 61,200 measured lines across 328 files. The exploration ledger and run binding have 27 uncovered lines combined. All of `src/mcp/` and `crates/scorchkit-mcp/` have another 1,030. Exercising every remaining line in those three areas would still leave 10,010 lines to reach the repository threshold. For comparison, the CLI has 2,211 uncovered lines, supply-chain analysis has 2,014, and reporting has 1,059. These are counts of uncovered lines, not estimates of how much any one functional test would cover.

### Integration validation resumed on 2026-12-15 (Chicago)

The isolated guest and Mac agreed on all 1,056 source and planning files before changes.
The guest PostgreSQL service was ready. The configured scratch volume and its swap were
inactive after startup. Verified the disk UUID against the guest configuration and mounted
the existing volume. The build account retains its loopback-only network boundary.

A fresh guest `just coverage` on the starting tree ran 35 targets, with 367 passes, six
documented ignores and no failures. LLVM measured 26,877 of 61,117 lines (43.98%).
The covered count matched December 5. The measured total differed by 83 lines. The
62% floor remained in force and the command exited 1.

The previous report, supply-chain and triage inspections identified three priorities.
Reopen the same evidence across formats, keep partial provider data out of current
snapshots, and check changes against durable history. Added public scenarios in
`report_review`, `provider_refresh` and `operator_review`. The fixtures use private
temporary files, loopback services, disposable PostgreSQL databases and local stand-ins
for offline tools. No production code, coverage exclusions or grant checks changed.

Ran `cargo llvm-cov --no-clean --ignore-filename-regex '(^|/)main\.rs$' --workspace --all-features --locked --no-fail-fast --test report_review --test provider_refresh --test operator_review`
in the build account with the local test database. All 17 passed. Reopened reports
preserved scanner identities and separate analysis. Empty incomplete and degraded runs
reported failure in SARIF. Rejected updates left the last valid snapshot selected.
The CLI and HTTP tests retrieved persisted state after restart, denied out-of-scope
registration and rejected wider configuration. Corrected the fixture to serialize
the full application config, look up the target in scan details and count the initial
triage transition. Strict all-feature Clippy passed on the three targets.

The cumulative development profile reported 30,954 of 61,117 lines (50.65%).
It includes earlier attempts. Only a fresh integration run can establish current coverage.

### Processor, model and job evidence (2026-12-15, continued)

The offline build account ran `just check` on the first batch. Integration, Clippy,
documentation and the local static tools passed. Gates 5 and 6 could not fetch RustSec
data from that account (12 passed, 2 failed, 6 fast-mode skips). Use the documented
`scorchkit-validate` launcher for the provisioned advisory and registry snapshot.

Ran the same focused coverage command with `--test model_analysis --test hooks --test job_lifecycle --test operator_review`.
All 26 passed. Cases cover exact model identity, a disposable loopback service with
redacted inputs and bounded replies, processor narrowing, immutable evidence, and
competing delivery workers. The CLI changed triage while a live HTTP reader saw
the same stored evidence and a new report count. The model and hook fixtures assert
the URL-encoded redaction marker and use a fixed collection time for repeated evidence.
The fixture service uses a synthetic credential defined only for a child test process.

Reran `--test job_lifecycle` after adding three interruption and recovery scenarios.
All 11 passed. Inert modules emitted progress, paused during the second record and
resumed from disk with the original scan ID and first record. Cancellation and loss
of the progress writer prevented success. Strict Clippy passed across these targets.
The cumulative profile reached 32,804 of 61,117 lines (53.67%).

### Mid-session clean coverage and independent review

Ran `scorchkit serve` in a temporary home with a local JSON-RPC client, no database,
and no external adapter. Sent `initialize` and three sequential `tools/call` requests
for `review_saved_run`. The client independently serialized and hashed an inventory
review with one proven goal, a test reference, a successful run and one explicit
negative entry. Expected a completed review, refusal of a changed objective with its
own recomputed run digest, then the original review again. Requests 2 and 4 returned
identical structured results for `review-7`, both supplied digests and zero gaps.
Request 3 returned `noncanonical exploration record` without a result. The server
exited successfully after stdin closed. A repeatable stdio case separately checked
crossed revisions and a duplicate field, then distinguished an evidenced running
review from a completed one. Both had zero gaps. Only the latter was complete.

Ran `scorchkit init http://127.0.0.1:8080/review` in an isolated directory with
an empty tool path. Expected a limited configuration and no overwrite. The CLI
selected quick with passive and active-safe effects. A second init for a different
loopback address left the SHA-256 unchanged. Integration coverage also checks no
TCP connection, explicit tool version reporting, local host stand-ins for saved
report analysis and the unchanged original report after rejected host responses.
The two clean-environment helpers forward the caller's LLVM profile destination
so child process observations survive deletion of their temporary homes.

Clean `just coverage` in the VM with the test database ran 38 targets, 405 passed,
zero failed and six existing explicit ignores. The integration-only result was
33,226 of 61,117 lines (54.36%), up 6,349 covered lines from the same-account
baseline. The unchanged 62% gate required 37,893 lines and exited 1, short by 4,667.

### Offline evidence review before the next full gate

Strict all-feature Clippy and focused integration runs passed for `provider_refresh`
(11), `mcp_tools` (85), `report_review` (12) and `application_dast_zap` (six local
cases, three unchanged explicit external-runtime ignores). A locally provisioned
secondary provider consumed the same inventory as the primary fixture. Both reports
remained readable. Bad inputs stopped downstream review and a broken second report
preserved the first result. Saved report exports rejected inconsistent identities,
ordering and status. Local HTTP exchange and HAR imports rejected invalid scope,
ambiguous header names, over-budget bodies and changed files.

The application review cases use a file copier and static reports. The copier does
not interpret the generated plan. A bound loopback listener observed no connections.
A listed URL alone did not prove the declared methods were observed. Missing files,
ambiguous versions and invalid reports could not create a successful assessment.
These cases do not certify an installed third-party runtime.

### First December 15 delivery attempt and dependency repair

The guest launcher ran `just validate` with RustSec
`e6a4960f44887d97ef7978baf51dbfcb12c89ef2` and registry
`656ad3664c3f208f880f8125e5733fb357a3df5b`. All 11 Clippy configurations,
422 workspace integration cases across 38 targets (six existing ignores), five
console HTTP cases and the other static checks passed. Both audit and deny rejected
serde_json 1.0.151 under RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
RUSTSEC-2026-0659. This was a real advisory result after successful provisioning.
The gate exited 1 with 12 checks passed, two failed and six skipped. It did not
measure coverage or issue a receipt.

Following the existing Stage 0 delivery repair scope, checked the official registry
record and Cargo archive for serde_json 1.0.157 against the same index revision.
SHA-256 matched `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`.
The minimum Rust version remains 1.71. Ran `cargo update --offline -p serde_json --precise 1.0.157`
for the workspace and the console manifest. Each lockfile diff against the failed
run contains just the version and checksum of that crate. Its optional preserve_order
feature is unused in these graphs. No dependency constraint, policy, ignore or
gate changed.

### More end-to-end validation on the patched lockfiles

- CLI and control HTTP: recovered an expired job without executing it, checked
  the same event over SSE and paged replay, preserved saved finding counts on
  restart and refused recovery of a set containing an out-of-scope target.
  Two independent workers reopened a single webhook. Only one loopback delivery
  was made. The team archive check also paged a denied rotation and the two
  records for an administrator's idempotent rotation on the current key.
- CLI and MCP: refreshed the same temporary provider cache across clients, changed
  from stale to ready, revoked refresh permission and verified the active snapshot
  and revision in both subsequent offline assessments. Invalid request metadata
  reached no download endpoint. Workflow planning preserved artifact order and
  required separate execution authority. Unsupported saved selections stayed narrow.
- Synthetic lockfiles and stored observations: checked stable identity and exact
  duplicate versions, requirement constraints, processor event order, and that
  metadata selection never reintroduces excluded modules. The guest's clean
  `just coverage` run passed 436 cases across 38 targets with six existing ignores.
  It exited 1 at 36,724 / 61,117 lines (60.09%), 1,169 below the unchanged floor.
- Subsequent targeted strict Clippy and instrumented tests passed for code_scan
  (11), cli (28), provider_refresh (16), extension_catalog (22), report_review (13)
  and application_dast_zap (six local, three explicit ignores). The CLI consumed
  local file-copy programs with only synthetic reports on its private PATH.
  Valid locations and ordered flows survived export. A malformed report could
  not remove a valid peer's observation. Permission-digest mismatch left the
  signed fixture catalog unchanged, and rollback preserved history. Missing and
  invalid producer outputs stopped both consumers. HTML, PDF input and SARIF kept
  separate coverage gaps and redacted details.
- With a local code path and three unauthorized families, `assess --profile quick`
  preserved the partial result, three failures and a degraded summary. The loopback
  listener received no connections. Default tracing writes warnings before the
  JSON on stdout in this case. The persisted JSON file parsed independently and
  matched the final document printed by the CLI. Track clean stdout separately.

### Additional regression identified during validation

On the unmodified infrastructure and cloud runners, the new all-feature
`external_tool_contract` integration cases under `retained::` use only inert
in-memory modules, a loopback address and an invented context label. They expect
an unavailable module to make an otherwise good result incomplete and a failed
module to make it degraded. Both runners emitted skip/error events and preserved
the legacy skipped rows, then returned Complete with an empty typed outcome
list. Both reopened reports consequently indicated success. The successful
subset passed. The focused target returned 13 passed and three failed. This
is independent of ledger compilation. Section 7 of the constitution keeps
pre-existing behavior repairs separate pending owner direction.

The original result constructors in commit `3296ac2` already initialized empty
outcomes and Complete (cloud lines 277–278, infrastructure lines 286–287).
The corresponding constructors in the current tree have the same behavior.
Reproduce with `cargo test --all-features --locked --test external_tool_contract retained::`
in the isolated build account. No built-in modules, external accounts, or live
network targets are involved in these three cases.

### Second December 15 delivery attempt

Ran `limactl shell --workdir=/ scorchkit -- scorchkit-validate` on the 1,083-file
snapshot with the updated workspace and console locks. The launcher verified
registry `e75a0c5b447dd4062b9c3b761ff84d2c04ddc079` and the same RustSec
revision as the first attempt. Both audit checks passed with their existing
warning policy (seven and five warnings). Deny passed advisories, bans, licenses
and sources. Formatting, all 11 Clippy states, rustdoc and static checks passed.
Integration stopped at `external_tool_contract` with the three discrepancies
above. Up to that point 14 targets ran, 180 passed, three failed and five were
explicitly ignored. The console check and later test targets were not reached
in that lane. The gate exited 1 with 13 passed, one failed and six skipped
(15, 17–19, 21–22). No receipt was produced.

### Diagnostic and approved reporting correction

Ran a clean `cargo llvm-cov` diagnostic with all 38 integration targets selected
from locked metadata as in `bin/integration.sh`, all features, the existing
main.rs exclusion and 62% floor, adding `--no-fail-fast` for failure collection.
The test command exited 101. A separate workspace report measured 38,164 of
61,117 lines (62.44%). All 448 passing cases, three failures and six explicit
ignores are accounted for. All three failures were the reporting regressions.
This was diagnostic evidence only. `just functional` separately passed the two
MCP-only saved-review cases over stdio restart and authenticated loopback HTTP.

The owner explicitly approved the two-runner correction with regression tests
and unchanged gates. The ticket and spec record the addition. Updated
`src/runner/infra_orchestrator.rs` and `src/runner/cloud_orchestrator.rs` to
record missing prerequisites, finding counts and failed modules, then call the
shared execution-status calculation. Kept the legacy skipped rows. Used the
existing redactor for errors in progress, event and saved output.

The focused all-feature `cargo test --test external_tool_contract` passed all
16 tests after the outcome repair. Added a synthetic error-value assertion
to both stream and persisted output. Strict all-feature Clippy passed on the
target. The three new cases use only registered in-process review modules.

Inspection checked success, missing-tool and mixed failure precedence, unchanged
event ordering and retained finding identities. The only new data is the existing
typed outcome representation. There is no new authority, transport, adapter,
retry or storage operation. The shared status logic avoids a separate precedence
implementation. The tests also compare the typed records after JSON reopening.

### Clean coverage following the approved repair

With the final error marker and redaction assertions in place, ran
`just coverage` through the guest build account with the migrated disposable
database, all features and one Cargo build job. The normal command exited 0.
All 38 targets completed with 451 passed, zero failed and six unchanged explicit
ignores. The three previously failing cases passed. LLVM covered 38,186 of
61,143 lines (62.45%). The 62% floor requires 37,909 lines on this revision.
The starting result was 26,877 of 61,117 (43.98%). No threshold or exclusion
changed. This is the coverage recipe, separate from the receipt-producing
`just validate` run.

## Phase 5 — Complete

The December 15 DIFF validation run through `scorchkit-validate` exited 0.
The VM verified the resulting receipt and the Mac verified the same receipt
against the original worktree before passing validation. All 20 gates passed,
including the browser, render, CSS, PostgreSQL and CLI/MCP lanes. The integration
suite reported 451 passed and six explicit ignores, plus five console cases.
Gate 15 counted 38,186 of 61,226 lines (62.37%) with the normal 62% floor.
The separate coverage recipe used a different denominator, as noted above.
The gate used RustSec e6a4960f44887d97ef7978baf51dbfcb12c89ef2 and registry
ba64541f5b17c801d10ae8c77c63fb49e5ce5ec8. Both dependency checks passed.

- Docs updated in the roadmap, exploration ledger guide and changelog.
- AAR submitted as AAR-036 on 2026-12-15. Reusable rules are in the knowledge register.
- Archive through `bash bin/pipeline.sh pass complete` into pipeline/completed
  and tickets/closed. Rerun the DIFF gate against those exact files before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Initial integration test compared the reopened ledger against the wrong fixture value. | Test assertion retained the pre-mutation fixture variable. | Corrected the assertion and reran the full focused suite. | Keep lifecycle tests explicit about the snapshot being asserted. |
| 2 | The first gate all-feature run failed four unrelated macOS path-sensitive tests. | Cargo used `/tmp` while `current_exe` resolved `/private/tmp`; `tempfile` used a noncanonical `/var` alias. | Repeated the exact all-feature suite with canonical `/private/tmp` paths; all workspace tests passed. | Supply canonical `TMPDIR` and `CARGO_TARGET_DIR` on this host; repair the separate test fixtures in their owning ticket. |
| 3 | Containerized PostgreSQL tools could not initially read or write host temporary fixture files. | `docker exec` tools saw the container filesystem, while Rust tests supplied host paths. | Disposable wrappers stream dump/SQL bytes across stdin/stdout; release and recovery suites passed. | Prefer a repository-owned disposable PostgreSQL harness that makes client-tool file transfer explicit. |
| 4 | The ordinary gate cannot produce a receipt. | New RustSec advisories, current ShellCheck diagnostics, and missing gate binaries affect the pre-existing repository/toolchain. | Left validation active and recorded exact blockers; made no advisory ignores, suppressions, or unrelated dependency upgrades. | Run a separately scoped dependency/toolchain maintenance pipeline before resuming TICKET-036 validation. |
