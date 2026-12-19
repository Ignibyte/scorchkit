# ScorchKit roadmap

**Local review beta · Reviewed 2026-12-19**

**The synthetic review is complete.** The [rehearsal report](../guide/foundation-rehearsal.md)
shows what the manager retained, what changed on retest and which inputs
were rejected. Check the [release receipt](FOUNDATION.md#6-foundation-rehearsal)
before starting the [private PHP evidence review](#after-the-foundation).
Product verification remains open.

For the current operator workflow, [open the OMP panel](../guide/omp.md)
and compare its [synthetic results](../guide/omp-rehearsal.md) with the
earlier foundation rehearsal.

## Proposed defensive review in tmux

**Direction confirmed 2026-12-19.** Use OMP with DeepSeek as the
conversational manager for defensive evidence review. Give the operator
one place to ask what has been reviewed, what is missing and which records
support the answer. Keep the [existing OMP rehearsal](../guide/omp.md)
synthetic and separate from this proposal.

| Participant | Responsibility | Limit |
|---|---|---|
| OMP and DeepSeek | Organize the review, track questions and explain approved summaries. | No direct access to private records or authority to change a decision. |
| Operator | Choose the approved data and open a separate Codex session in tmux with Daybreak enabled on a supported model. | A model listed as available still needs a successful turn. |
| Codex with Daybreak Blue | Offer a second reading of a permitted summary and explain gaps in supporting records. | Keep interpretation separate from evidence and retain disagreements. |
| ScorchKit | Reconcile original inputs, decisions and independent verification. | A completed conversation or a stopped process cannot establish a pass. |

**Communication milestone.** Show the manager and the operator the same
redacted progress and completed results across tmux windows. Begin with
an operator-approved, read-only status view. Show which revision a result
belongs to, when it was observed, whether it is synthetic, which questions
remain open and whether usage was reported. Keep private IDs and raw
transcripts out of shared views. The operator controls startup and sharing.
Automatic session control, prompt forwarding and retries through another
provider are outside this milestone.

**Acceptance test.** Use two fictional records. Compare the manager's
summary with the [independent reading](../guide/blue-rehearsal.md).
Detach and reattach, then check a stale result, a missing session,
an interruption and a refusal. Preserve completed work and the original
reason for each gap. No message, category label or terminal event can
authorize an action. Changes to the reviewed revision invalidate old
conclusions. Keep formal decisions reproducible without either model.

This direction is planned. The [current test plan](../guide/defensive-review.md)
covers local replay, and the recorded model comparison covers one reading.
Neither demonstrates a live connection between the two hosts.

## Delivered

The original SK series is complete through SK-057. The repository ticket
numbers below follow a separate sequence. Tickets 036–038
added the review ledger, managed inventory and isolated Linux client. Ticket
040 adds [offline review of saved findings](../guide/saved-findings.md).
Tickets 041–047 add [offline control reviews](../guide/control-reviews.md)
with revision-bound plans, evidence matching, signed results, separate
reviewer notes, stop records, independent fix review and private reports.
Ticket 048 connects the [review workflow](../guide/control-reviews.md#follow-the-review-workflow)
to opt-in host stops and a read-only Daybreak handoff. The coordinator
selects evidence for review without starting agents or scans.
Ticket 049 adds a [host-managed specialist round](../guide/specialist-review.md)
with skill-bound assignments, a separate closing review and explicit gaps on early stop.
Ticket 050 evaluated [33 sources](../research/source-register.md) and tested two
standalone readers on synthetic data. Ticket 051 schedules the resulting work.
Tickets 052–056 cover [saved evidence](../architecture/review-evidence.md),
handoffs, dated retests and [private context](../guide/private-review-context.md).
Ticket 057 checks [the host release](../guide/host-readiness.md) and reconciles
the packaged instructions with the published operations.
Ticket 058 closes [both standalone comparisons](../research/standalone-decisions.md).
Neither program is a prerequisite or part of the release.
Ticket 059 joins the specialist round, trusted Stop, repeated replay and
signed repair checks in a [single scenario](../guide/foundation-rehearsal.md#repeat-the-checks).
Ticket 062 adds [an OMP operator interface](../guide/omp.md) on Apple silicon.
Its [restart and replay rehearsal](../guide/omp-rehearsal.md) covers synthetic
records only. Live provider qualification and private product evidence remain open.
Tickets 064–065 fix input handling in the offline panel and add
[`just review-check`](../guide/defensive-review.md). Ticket 066 compares
a text-only Daybreak response with two synthetic saved snapshots.
Ticket 067 confirms [three installed host callbacks](../guide/host-callback-trial.md)
against the passive registration and independent restart checks.
Ticket 068 documents [how to pin a private review](../guide/private-baseline.md)
to one implementation. Replaying an earlier record leaves the current
release decision open.
See [the readiness decision](LOCAL-BETA.md) for scope and limits.
Check the [open queue](tickets/INDEX.md) for
current work and the [baseline history](BASELINE.md) for earlier releases.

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
| 4 | [Host and skill readiness](FOUNDATION.md#4-host-and-skill-readiness) | A second host reconciles skills and MCP operations, rejects stale assignments and reproduces a trusted Stop. |
| 5 | [Standalone tool decisions](FOUNDATION.md#5-standalone-tool-decisions) | Compare Guardana and AgentShield separately against native checks. Deliver any admitted adapter or document the reason to exclude it. |
| 6 | [Foundation rehearsal](FOUNDATION.md#6-foundation-rehearsal) | Run the entire synthetic review through fix, independent verification, Stop, restart and reopening. Keep negative cases unresolved or rejected and retain the delivery receipt. |
| 7 | [Private PHP product review](#after-the-foundation) | Pin the product boundary, confirm independent evidence and verify a genuine case. Preserve any unmet requirement. |

The build includes the ten selected design improvements and checks derived
from all three references. [Nine deferred candidates](FOUNDATION.md#deferred-candidates)
have explicit reasons to revisit them. [Ten exclusions](FOUNDATION.md#excluded-from-the-build)
stay outside the build. Neither group delays the foundation rehearsal.

## After the foundation

**Step 7 · PHP Lotline.** Once the milestone 6 receipt matches, review saved
evidence privately in this order. Keep application data and case identifiers
outside this repository. The foundation check confers no target permissions.

1. **Agree on product scope.** The product owner and manager pin the PHP revision,
   organization boundary, deployment isolation, role matrix, sensitive actions
   and required cases. Identify an owner for each gap. Keep Rustal evidence separate.
2. **Connect independent product evidence.** The CI maintainer and verifier
   start with session termination, then cover applicable isolation decisions,
   audit events and release inventory. Authenticate the issuer and retain the
   signed results, unresolved controls and redacted report.
3. **Verify one genuine case.** Reconcile a complete nonempty saved review,
   original evidence, fix revision and independent receipt. Replay after restart
   and check that contradictory evidence reopens the decision. If a genuine
   case is unavailable, keep this step open.

Future specialist roles may cover dependencies, effective configuration, data
privacy or fix verification. Add a role only when its question, inputs, adverse
evidence and completion rule are distinct. Broader shared use also requires
authenticated custody, concurrent edit handling and a retention policy.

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
