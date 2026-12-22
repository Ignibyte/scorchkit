# ScorchKit roadmap

**Local review beta · 22 December 2026**

## Project component identity

- [A01, TICKET-115](tickets/closed/TICKET-115-component-architecture.md) documents [the runtime and its boundaries](../architecture/project-runtime.md).

- [A02, TICKET-116](tickets/closed/TICKET-116-component-binaries.md) separates the service and worker binaries and preserves earlier receipt identities.

- [A03, TICKET-117](tickets/closed/TICKET-117-component-doctor.md) adds [observed component readiness](../../integrations/project/README.md#read-the-component-report) to doctor.

- [A04, TICKET-118](tickets/closed/TICKET-118-component-agent-guide.md) aligns the installed guides, roles and project skills with the observed components.

- [A05, TICKET-119](tickets/closed/TICKET-119-component-acceptance.md) qualifies [the 1.3.19 ARM64 candidate](COMPONENT-ACCEPTANCE.md) and confirms a single-project installation after restart.

## Blue Team delivery plan

The [19-step roadmap](intake/INTAKE-blue-team-review.md#delivery-order)
now has 19 closed implementation and readiness tickets, including B04A.
The [qualification matrix](BLUE-ACCEPTANCE.md) covers 91 requirements
and nine cross-ticket scenarios. Native ARM64 passed the local rehearsal.
Native AMD64, live Blue, a private product review and publication remain
separate decisions.

[B01, TICKET-094](tickets/closed/TICKET-094-blue-footprint.md) introduced
the project footprint.
The [1.3 candidate](../../integrations/project/template/docs/reference/inputs.md#private-release-footprint)
preserves release snapshots across rollback and restart on ARM64.
The published distribution remains 1.2.0. See the [acceptance record](pipeline/completed/blue-footprint.notes.md).
The [B02 capability report](tickets/closed/TICKET-095-blue-capabilities.md)
matched observed discovery and all three local Codex calls.
[B03 worker receipts](tickets/closed/TICKET-096-blue-worker.md) now survive restart.
The [B04 exploration ledger](tickets/closed/TICKET-097-blue-ledger.md)
tracks per-question proof, limits and interrupted work. [B04A assignment enforcement](tickets/closed/TICKET-098-blue-enforcement.md)
now protects the managed review in the Rust service. The [B05 project manager](tickets/closed/TICKET-099-blue-manager.md)
provides a reproducible, cited brief in Codex and the CLI. Live Blue acceptance
is held for separate authorization. [B06 build evidence](tickets/closed/TICKET-100-blue-build.md)
separates local checksum exceptions from an independent build statement.
[B07 offline inventory support](tickets/closed/TICKET-101-blue-sbom.md)
adds private Cargo generation and scoped validation and comparison.
[B08 release evidence](tickets/closed/TICKET-102-blue-provenance.md)
verifies supplied issuer and producer evidence independently of declaration coverage.
[B09 saved report review](tickets/closed/TICKET-103-blue-reports.md)
groups approved retained summaries without attributing new assessment coverage.
[B10 configuration evidence](tickets/closed/TICKET-104-blue-configuration.md)
compares one approved response class with current saved metadata and separate intent.
[B11 certificate review](tickets/closed/TICKET-105-blue-certificates.md)
compares one supplied public certificate with a declared deployment and a fixed renewal window.
[B12 saved control review](tickets/closed/TICKET-106-blue-controls.md)
replays the original signed control reader against the approved subject, build and issuer policy.
[B13 specialist coordination](tickets/closed/TICKET-107-blue-panel.md)
binds formal replies and a separate CLOSE to the managed review while retaining supplementary requirements.
[B14 remediation verification](tickets/closed/TICKET-108-blue-recheck.md)
records scoped repair decisions, distinguishes changed dependencies and retains proof of earlier failures.
[B15 private status](tickets/closed/TICKET-109-blue-status.md)
compares private manager reviews and binds one permitted excerpt to the exact audience, evidence, display bytes and expiry.
[B16 unified kit](tickets/closed/TICKET-110-blue-kit.md)
packages the verified Kali worker with the service, report builder and database. The offline candidate checks native ARM64, existing images and original storage before upgrade.
[B17 acceptance](tickets/closed/TICKET-111-blue-acceptance.md)
rehearsed the same fictional application through deployment, independent verification and targeted reopening. The [acceptance matrix](BLUE-ACCEPTANCE.md) records native ARM64 results and outstanding claims.
[B18 pilot readiness](tickets/closed/TICKET-112-blue-pilot.md)
provides the [offline owner handoff](../guide/pilot-readiness.md). The actual UCSOS review is pending and each rollout decision is on hold.
The next step is a separately authorized, private product review if the owner supplies the approved evidence.
The [B04A enforcement foundation](intake/INTAKE-blue-enforcement.md)
requires ScorchKit to check every managed agent and subagent assignment
across Codex, Claude Code, OMP and clients without hooks. It precedes
manager integration and specialist dispatch.
The fictional project remembers the release, runs an
approved Kali check through the local client, explains what is still open and
resumes after a restart. The [verified inventory](intake/INTAKE-blue-capabilities.md#verified-inventory)
distinguishes working tools, packaged utilities and proposed additions.
The [project loop](intake/INTAKE-blue-team-review.md#how-a-review-runs)
and [acceptance rules](intake/INTAKE-blue-team-review.md#acceptance-for-every-ticket)
cover delivery through a separately authorized product pilot.

## Earlier local review beta

**The earlier two-reader rehearsal completed on fictional data.**
DeepSeek in OMP and a separate Codex session read both examples. All
12 structured claims matched the original reports. The
[acceptance record](REVIEW-ACCEPTANCE.md#acceptance-cases) covers
13 cases, including loss of a window and withdrawal of permission.

| Area | Where we are | What remains |
|---|---|---|
| [Project distribution](../../integrations/project/distribution/START.md) | [1.2.0](https://github.com/Ignibyte/scorchkit-distribution/releases/tag/v1.2.0) installs through npx from the separate public GitHub repository. [Clean Ubuntu trials](knowledge/aar/AAR-092-private-distribution.md) verified anonymous registry pulls and signed release downloads, native OMP delegation and a compiled report. The Mac also exercised npm 12. | Repeat the [publisher checks](../../integrations/project/distribution/README.md) for each new release. Keep the publisher key backed up privately. |
| [Docker project kit](../../integrations/project/README.md) | [Kit 1.2](knowledge/aar/AAR-091-portable-install.md) bundles the service, database and offline compiler for ARM64 and AMD64. A clean Linux installation and a fresh on-device reply after OMP restart passed. [Blackfrost](knowledge/aar/AAR-090-portable-omp.md) exercised reviewers and report authoring. | Verify native AMD64 hardware. The current AMD64 result uses Rosetta. OMP may request Keychain access again on restart. |
| [Live release inventory](../guide/omp-inventory.md) | Native OMP used the Linux inventory, DeepSeek and Muse reviewers, and a separate Codex reading. Switching back preserved the signed reader and enrolled report. | Local acceptance used an empty home under the existing macOS user. A separate system account and distribution to other machines were outside this test. |
| [Foundation](#milestones-in-order) | Steps 1–6 complete on fictional data. | Preserve the [rehearsal results](../guide/foundation-rehearsal.md) as the comparison for future changes. |
| [Saved reviews](../guide/private-baseline.md#when-the-saved-review-is-empty) | [Ticket 069](tickets/closed/TICKET-069-saved-reconciliation.md) preserves zero cases and four open controls across Stop. | Compare the [two saved examples](../guide/review-status.md#try-the-two-fictional-records) with both models offline. |
| [Defensive review in tmux](#defensive-review-in-tmux) | Both [tmux windows](../guide/tmux-status.md) reproduced the approved record and [observed readings](../guide/reader-comparison.md). | Repeat the local checks on a new release. Recheck permission and identity for any new reading. |
| [OMP application](../guide/reader.md) | The native host provides signed installation, project selection and [consent for live fictional readings](../guide/reader.md#ask-a-live-reader). | A separate clean macOS login remains open. Both installation paths need independent results on one signed build. The hosted console check is blocked on private Rustal access. |
| [PHP Lotline](#after-the-foundation) | Step 7 remains open. An earlier review has a pinned baseline. | Confirm the release scope, obtain independent control evidence and verify a genuine repair. |

A release decision for Lotline still requires evidence from that product.

<a id="proposed-defensive-review-in-tmux"></a>

## Defensive review in tmux

**The operator uses DeepSeek in OMP for conversation.** The operator decides when
to open a separate Codex session with Daybreak enabled and what summary
to share. ScorchKit owns the recorded decision. The current
[OMP extension](../guide/omp.md) uses simulated responses and has no live
connection to Codex.

| Participant | Responsibility | Limit |
|---|---|---|
| Operator | Approve the record, the audience and the scope of the second reading. Control startup and sharing. | Approval applies to one version of the summary. |
| OMP with DeepSeek | Track unanswered questions and explain saved cases, control coverage, disagreements and the next evidence needed. | Describe the approved summary only. Preserve denials and missing results. |
| Codex with Daybreak Blue | Give an independent interpretation of the same permitted facts on a supported model. | Report whether a response was observed. A second opinion cannot substitute for a specialist reply, a closing review or a signed result. |
| ScorchKit | Compare original records with the accepted plan and retain the history of decisions. | Determine formal status independently of either conversation. |
| tmux | Clear both views on detach. Require explicit confirmation before redisplay. | A visible pane or a terminated process says nothing about verification. |

<a id="remaining-software-work"></a>

### Software acceptance

| Step | Delivered | Evidence |
|---|---|---|
| 1 | Saved review baseline, 069 | [Empty export with a Stop](../guide/private-baseline.md#when-the-saved-review-is-empty). All four missing citations remained visible. |
| 2 | Operator-approved summary, 070 | [Three record states](../guide/review-status.md). An unavailable record, zero cases and two open cases were distinct with both clients offline. |
| 3 | Two read-only tmux windows, 071 | [Terminal rehearsal](../guide/tmux-status.md). Both panes cleared after detach. Withdrawal, loss, interruption and historical replay preserved the source. |
| 4 | Compare the two readings, 072 | [Observed claims and usage](../guide/reader-comparison.md). Four live replies were evaluated against the two original reports. |
| 5 | Combined assessment, 072 | [Acceptance results](REVIEW-ACCEPTANCE.md#acceptance-cases) include incorrect agreement, missing roles and proof that the formal reports reproduced byte for byte. |

The communication milestone covers **shared status only**. It excludes
automatic session control, prompt forwarding and retries through another
provider. Nothing in a summary, a category label or a callback can
authorize an action. If a reader is unavailable, retain the gap and keep
the original offline report accessible.

Use the [end-to-end test plan](../guide/defensive-review.md) to repeat
the [acceptance checks](REVIEW-ACCEPTANCE.md).

## Delivered

The original SK series is complete through SK-057. Repository tickets
use a separate sequence. The [readiness decision](LOCAL-BETA.md) defines
the beta's operating limits. The [baseline history](BASELINE.md) records
earlier releases.

| Tickets | Delivered work | Evidence and limits |
|---|---|---|
| 036–038 | Review ledger, managed inventory and isolated Linux client | [Inventory workflow](#investigation-review-loop) |
| 040–047 | Saved reports, signed control results, independent repair review and private reports | [Saved findings](../guide/saved-findings.md) and [control reviews](../guide/control-reviews.md) |
| 048–049 | Optional host stops, read-only handoff of saved Daybreak records, specialist assignments and closing review | [Review workflow](../guide/control-reviews.md#follow-the-review-workflow) and [specialist rounds](../guide/specialist-review.md) |
| 050–059 | Research, evidence reconciliation, private reporting, host readiness and the foundation rehearsal | [33 source decisions](../research/source-register.md), [work log](FOUNDATION.md#work-log) and [synthetic outcome](../guide/foundation-rehearsal.md) |
| 060–063 | Operator guide, host-neutral roles and the OMP panel on Apple silicon | [OMP guide](../guide/omp.md) and [restart with simulated replies](../guide/omp-rehearsal.md) |
| 064–065 | Local handling of ordinary text and a focused offline review suite | [Panel behavior](../guide/omp.md#rehearse-a-refusal-and-restart) and [defensive test plan](../guide/defensive-review.md) |
| 066 | One text comparison on two synthetic snapshots | [Nine fields matched](../guide/blue-rehearsal.md). The client requested Daybreak Blue. The event stream did not independently confirm the server's selection. |
| 067 | Stop, SubagentStop and Interrupt observations on one installation | [Callback trial](../guide/host-callback-trial.md). Separate turn records distinguish a child finish from a terminal parent event. |
| 068 | Private records pinned to an implementation, revision and policy | [Baseline procedure](../guide/private-baseline.md). A matching historical report leaves the current release decision open. |
| 069 | Empty review and terminal replay | [Four unanswered controls](../guide/private-baseline.md#when-the-saved-review-is-empty) retain their reasons despite zero cases. |
| 070 | Approved status, reading comparisons and usage | [Review status](../guide/review-status.md) binds approval to the private version and keeps disagreements separate from formal evidence. |
| 071 | Read-only tmux viewer | [Terminal rehearsal](../guide/tmux-status.md#check-the-workflow-offline) confirms both captures, withdrawal, missing windows, interruption and offline replay. |
| 072 | Observed two independent readings per example and verified the shared view | [Twelve claims](../guide/reader-comparison.md) matched both formal reports. The [13 acceptance cases](REVIEW-ACCEPTANCE.md#acceptance-cases) preserve the separate product decision. |
| 073 | Open a saved project in ordinary OMP | [The Mac reader](../guide/reader.md) distinguishes zero, two, one and unknown cases, keeps projects separate and reopens the selected source after restart. |
| 074 | CI prerequisites for the reader | [Separate tool compiler and PostgreSQL clients](../guide/development.md#match-the-ci-tool-versions). The hosted database, coverage and Apple silicon jobs passed at 753349b. Further tool setup and Windows test issues remain. |
| 075 | Reversible local installation | The [signed candidate](../guide/reader-install.md) checks commands, six role files, recovery and reinstall on isolated Apple silicon home directories. A local signature carries no Apple notarization claim. |
| 076 | Runner tools and platform tests | The [pinned secret checker](../guide/development.md#match-the-ci-tool-versions) ran on hosted Linux. A private console checkout is still required for the fast gate. |
| 077 | Attributed fictional readings | [Private preview and reading history](../guide/reader.md#ask-a-live-reader) separate each role’s observations, refusals, interruptions and usage from the formal decision. |
| 078–079 | Native integration test selection | The [test and coverage commands](../guide/development.md) use the same Cargo target list without Windows line endings. |
| 080 | Compact fictional answers | The [reader](../guide/reader.md#ask-a-live-reader) requests a short JSON object within the original limit. An incomplete answer keeps its reported usage and leaves the role unresolved. |
| 081 | Windows compatibility | The [development guide](../guide/development.md) records the CLI stack reserve, stable checkout and local file publication rules. The native job at 2cbc190 reached all 38 targets and narrowed the failures to catalog identity and the provider fixture. |
| 082 | Cross-platform authorization checks | [Catalog rechecks](../architecture/extensions.md) retain the approved canonical location on Windows. The CLI policy fixture uses the built executable. Hosted Windows passed 37 of 38 test executables on d73a281. Catalog rechecks still failed. |
| 083 | Windows catalog location | [Approved location checks](../architecture/extensions.md) compare the complete canonical location. A second catalog with identical original bytes cannot hide a revocation. [Windows CI](https://github.com/Ignibyte/scorchkit/actions/runs/50585191209) passed all 21 catalog cases on 7e8903b. |
| 084 | Webhook JSON output | The [CLI](../architecture/hooks.md) keeps query diagnostics and slow database warnings on stderr. The public test parses the entire list response with query tracing enabled. |
| 085 | Release source identity | The [release guide](../guide/releases.md) and package metadata identify the canonical repository. The verification rehearsal rejects the former spelling and an unrelated source. The [private reader](../guide/reader-install.md) uses a separate package and verification key. |
| 086 | CLI diagnostics | All command tracing now uses stderr. [Public CLI checks](../guide/development.md#test-public-behavior) parse complete database lists under ordinary and debug logging and check that malformed IDs produce no stdout. |
| 087 | Original VM inventory | [Retained guest evidence](../guide/omp-inventory.md) remains accessible through `omp-inventory`. |
| 088 | Local files | [Profile collection and recovery](../guide/local-files.md) keep build output separate from retained packages. |
| 089 | Section 8 project setup | [ARM64 acceptance](knowledge/aar/AAR-089-project-bootstrap.md) covered init, up, ordinary OMP, reviewer dispatch, inventory parity, offline report modules, rollback and recovery. |
| 090 | Native OMP provider setup | [Live trial](knowledge/aar/AAR-090-portable-omp.md) covered reviewer delegation, report edits and recovery of a conversation. |
| 091 | Portable installation | [Distribution checks](knowledge/aar/AAR-091-portable-install.md) covered a clean Linux VM, two image architectures and rollback using the original kits. |

## Separate local defense workflow

[Ticket 093](../../integrations/defense/README.md) adds an independent developer
build for local inventory measurements, metadata review and report comparison.
Its project-scoped MCP tools accept no paths or commands. A local Codex client
can use them without OMP or the previous inventory VM. The published Docker kit
keeps its existing interface. Provider access and independent readings require
separate confirmation. A successful local comparison proves reproducibility only.

## Milestones in order

The [work log](FOUNDATION.md#work-log) links the first six steps to their
implementation and checks. They use synthetic data. Step 7 has its own scope,
issuers and evidence. Keep one implementation [ticket](tickets/INDEX.md)
active at a time.

| Order | Deliverable | What must be true to advance |
|---|---|---|
| 1 | [Evidence and replay](FOUNDATION.md#1-evidence-and-replay) | Consistent replay can still show incomplete coverage. Duplicate summaries count once. A changed artifact or wrong signature cannot satisfy a case. |
| 2 | [Manager and specialist handoffs](FOUNDATION.md#2-manager-and-specialist-handoffs) | Interrupted rounds retain pending work, disagreements and reassignment history. A partial handoff explains exactly what is missing. |
| 3 | [Fix decisions, privacy and advisory context](FOUNDATION.md#3-fix-decisions-privacy-and-advisory-context) | Reports preserve original evidence and unverified scope. Retests, redaction, retention and dated advisory changes survive replay. |
| 4 | [Host and skill readiness](FOUNDATION.md#4-host-and-skill-readiness) | The second host reconciles skills and MCP operations, rejects stale assignments and replays the saved Stop. Only the [original host](../architecture/host-readiness.md#cross-host-check-on-17-december-2026) observed the callback. |
| 5 | [Standalone tool decisions](FOUNDATION.md#5-standalone-tool-decisions) | Compare Guardana and AgentShield separately against native checks. Deliver any admitted adapter or document the reason to exclude it. |
| 6 | [Foundation rehearsal](FOUNDATION.md#6-foundation-rehearsal) | Run the entire synthetic review through fix, independent verification, Stop, restart and reopening. Keep negative cases unresolved or rejected and retain the delivery receipt. |
| 7 | [Private PHP product review](#after-the-foundation) | Pin the product boundary, confirm independent evidence and verify a genuine case. Preserve any unmet requirement. |

The build includes the ten selected design improvements and checks derived
from all three references. [Nine deferred candidates](FOUNDATION.md#deferred-candidates)
have explicit reasons to revisit them. [Ten exclusions](FOUNDATION.md#excluded-from-the-build)
stay outside the build. Neither group delays the foundation rehearsal.

## After the foundation

**Step 7 · PHP Lotline remains open.** The [earlier review](LOCAL-BETA.md#control-and-specialist-review)
established a historical reference. The saved export showed no visible
cases or runs and processing status was unknown. SESSION lacked a signed
result. TENANT, AUDIT and BUILD remained unexamined. Those observations
apply only to the retained record.

Before considering a product decision, confirm the
[foundation receipt](FOUNDATION.md#6-foundation-rehearsal) and keep product
records, identities and supporting evidence outside this repository.
A foundation receipt grants no target permissions.

| Decision | Responsible role | Evidence needed to close it |
|---|---|---|
| Which release is in scope? | Product owner and review manager | Confirm the PHP commit, organization and deployment boundaries, roles, sensitive actions, required cases, exclusions, policy and owner for each gap. Keep Rustal records separate. |
| Is session termination verified? | CI maintainer and independent verifier | Authenticate the issuer and match the signed result to the approved plan, original evidence and required session cases. A previous unsigned claim stays unverified. |
| Are the other controls supported? | Product owner and control reviewers | Retain independent results for applicable isolation decisions, attributable audit events and the release inventory. Record missing proof and any approved exclusions separately. |
| Has a real repair been verified? | Change owner and a separate verifier | Reconcile a complete nonempty saved review, the original case, change revision and an independently authenticated receipt. Preserve the original checkpoint and the outcome for each affected part. |
| Is the decision reproducible? | Release reviewer | Reopening the retained records reproduces the decision. Later contradictory evidence reopens only the affected decision. The private report records remaining limitations and reviewer sign-off. |

If no genuine case is available, leave repair verification open. Use the
[fictional repair history](../guide/foundation-rehearsal.md#what-the-manager-saw)
for software acceptance only. Wider shared use also requires authenticated
custody, concurrent edit handling and a retention policy.

Future specialist roles may cover dependencies, effective configuration,
data privacy or fix verification. Add a role only when its question,
inputs, adverse evidence and completion rule are distinct.

## Tool and design policy

The [33-source review](../research/README.md) maps each candidate to a stage.
The [standalone evaluations](../research/standalone-decisions.md) found
that neither an inspection exit nor a configuration grade proves coverage.
Keep the signed result, complete input inventory and Stop record authoritative.

- Use independently distributed task executables through a reviewed boundary. Verify provenance, license, platform support, permissions, egress, output limits and cleanup on a synthetic fixture before adoption. Keep tool output as attributed evidence.
- For agent frameworks and skills, document the useful behavior and its failure cases, then design an original implementation against ScorchKit contracts. Do not transplant source, prompts, rules or workflows.
- Keep models and external services behind explicit host decisions. Measure a candidate against the current workflow on the same records. An evaluation grants no standing installation or execution authority.

## Other decisions

| Decision | Evidence and next step |
|---|---|
| Deploy on another host | Run the [isolation check](../guide/isolated-review.md) with a disposable cell on that host before using real records. The reference test covers one Linux configuration. |
| Finish timestamp maintenance | The root storage feature still uses `chrono` and `croner`. The [migration notes](intake/INTAKE-timestamp-compatibility.md) record schedule differences that a replacement must resolve while preserving saved references. |
| Qualify a host release | Compare the [reviewed files and catalogs](../guide/host-readiness.md), then confirm effective configuration, session access and trusted callbacks on that machine. Repeat after upgrading. |
| Consider broader review features | The [suite proposal](intake/INTAKE-security-suite-architecture.md) describes additional coverage, assessment packs and a shared work graph. The [investigation proposal](intake/INTAKE-investigation-workflow.md) goes beyond inventory. Each expansion needs a scoped ticket. |

An intake describes a proposal. Its original `candidate` label may survive
delivery in another ticket. For example, the [SDK review](intake/INTAKE-mcp-sdk-review.md)
fed [036](pipeline/completed/artex-exploration.notes.md). The [closed tickets](tickets/closed/)
record delivery. The [development guide](../guide/development.md) explains how to
start new work.

## Investigation review loop

Start with the [operator guide](../guide/managed-review.md) or open the
[sample timeline](../../tests/fixtures/console/review.html). The inventory workflow
answers a single, verifiable question about a retained inventory. It reads
Cargo and npm lockfiles or supplied CycloneDX and SPDX JSON documents. A count only describes that input.

| What the reviewer can do | Delivered behavior |
|---|---|
| [Define a review](intake/INTAKE-investigation-run-purpose.md) | Bind a named goal and completion criterion to a project, engagement, input digest and one passive module. Check current grants on each edit. |
| [Resume by name](intake/INTAKE-saved-review-revisions.md) | Read the latest or a pinned revision after restart. Only one competing change can advance a revision. Identical retries return the original decision. |
| [Review evidence](intake/INTAKE-investigation-transitions.md) | Select, collect, cite and evaluate a result. Resolve the question or record a gap, detour or interruption. A different purpose needs its own run. Reopen a proven question only with fresh evidence. |
| [Use a managed agent](intake/INTAKE-managed-investigation-session.md) | The dedicated MCP stream exposes two review operations. Syft and Trivy installation hints explain how to interpret existing inventory exports. The stream cannot launch tools. |
| [Revisit the timeline](intake/INTAKE-local-investigation-viewer.md) | Read the same decisions, citations, denials and outcome in terminal, JSON or a self-contained browser page. |

[036](tickets/closed/TICKET-036-artex-exploration.md) delivered the
[ledger and task binding](../architecture/exploration-ledger.md).
[037](tickets/closed/TICKET-037-managed-review.md) delivered these five steps
together for the local inventory beta. Its [validation record](pipeline/completed/managed-review.notes.md)
covers synthetic evidence, two isolated projects, restart and a managed client.
The [ARTEX comparison](../architecture/artex-clean-room-port.md) documents the design background.

[038](tickets/closed/TICKET-038-isolated-inventory.md) completed the first
approved local product trial and expanded the catalog. An independent reader
confirmed the three saved decisions. The isolated reference client reproduced
all three counts with identical citations. See the
[trial and deployment record](pipeline/completed/isolated-inventory.notes.md).

### Remaining investigation tickets

None are open for the local inventory sequence. The [Linux profile](../guide/isolated-review.md)
confines one static client to a private stream and one pinned
module. Separate shells, existing agent hosts and other operating systems
retain their own access controls.

Additional formats should have their own counting rule, provenance, grant
and replay checks. External tool execution and public hosting remain outside
this inventory beta. The [team service](../architecture/team-service.md)
continues to require PostgreSQL and one exclusive lease per cell.

## Product boundary

ScorchKit owns deterministic application-security effects and evidence:

- engagement authorization, target scope, capabilities, and effect classes;
- source analysis, secrets, dependencies, application IaC, artifact analysis, web/API DAST, and
  code-informed application testing;
- network, process, time, concurrency, output, credential, and filesystem controls;
- raw observations, findings, evidence, artifacts, correlation, and reports;
- jobs, schedules, persistence, audit events, CLI operations, and MCP tools.

Agent hosts own reasoning around those controls:

- natural-language interaction and threat modeling;
- scan-plan proposals within an existing engagement;
- source-level semantic review;
- prioritization, explanation, and remediation planning;
- interpretation that remains labeled separately from scanner evidence.

The [review host](../guide/review-host.md) coordinates independent specialists and a separate closing reviewer. The CLI works offline without a model. ScorchKit retains authorization, evidence and workflow state.

The core product does not implicitly select general port and network enumeration, Active Directory,
SMB, Kerberos, password spraying, cloud-account posture, persistence, lateral movement, or
general-purpose exploit frameworks. Existing adapters remain available through an explicit
compatibility or future extension surface until a reviewed deprecation decides their disposition.
Application deployment definitions, containers, Kubernetes manifests, and cloud configuration that
directly describe the assessed application remain in scope.

## Current source census

The [registry contracts](../../tests/module_census.rs) check these counts. The
[workspace guide](../architecture/workspace.md) lists package ownership.

| Family | Count | Source of truth |
|---|---:|---|
| DAST and recon | 89 | 10 recon + 35 scanner + 44 tool adapters |
| SAST | 22 | 1 native module + 21 tool adapters |
| Infrastructure | 4 or 5 | 4 registered modules plus configured CVE correlation |
| Cloud | 5 | Bounded external-tool adapters; 12 native provider modules are private and test-only |
| Maximum | 122 | All production registries, including optional CVE correlation |

Of the 44 DAST tool adapters, 43 are bounded one-shot processes and Interactsh owns a long-lived
callback session. All 21 SAST adapters are bounded one-shot processes.

This census is an inventory, not the intended default product surface. SK-034 introduced an
application-security classification and prevents non-application families from implicit host, CLI,
MCP, or profile selection while preserving an explicit compatibility catalog.

Supported production hosts are Linux, macOS, and Windows. Unix process groups and Windows
kill-on-close Job Objects enforce the same bounded descendant-process cleanup contract.

## Quality system

Follow [the development workflow](../guide/development.md#use-the-repository-pipeline).
Run `just check` during development. Run `just validate` before completion and
again after archival. Verify the receipt against the final worktree. The
[constitution](../../CONSTITUTION.md) owns the gate list and coverage floor.

## Recurring maintenance

Review advisories, licenses and unused dependencies. Recheck performance,
resource limits, cancellation and failure handling on local fixtures.
Any lab work requires its own [authorization](../../SECURITY.md).

## Definition of done for future work

- The ticket contains one observable EARS requirement and verification method per behavior.
- The operator confirmed the plan and design through the pipeline.
- Implementation matches the confirmed file and boundary design.
- Correctness, security, data-integrity, and simplification findings have dispositions.
- Every new effect path has authorization, audit, redaction, timeout, cleanup, and negative tests.
- The exact changed worktree passes the required DIFF or FULL gate.
- Public CLI, MCP, config, report, storage, and plugin compatibility is documented.
- Durable lessons are recorded in the AAR and knowledge register.
- No floor, exclusion, retry, skip, suppression, or advisory exception was broadened to obtain green.
