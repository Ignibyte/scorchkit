---
title: INTAKE-blue-team-review
status: promoted
created: 2026-12-21
ticket: TICKET-094
pipeline_spec: docs/planning/pipeline/completed/blue-footprint.spec.md
---

# Blue Team delivery roadmap

**Delivery record · 22 December 2026** · [Verified tool inventory](INTAKE-blue-capabilities.md#verified-inventory) · [Implementation order](#delivery-order) · [Acceptance](#acceptance-for-every-ticket)

**First useful outcome.** Start Codex inside an existing project. Ask “What changed in this release, what can you check and what still needs evidence?” The manager reads the project, runs an approved local check through ScorchKit, cites the result, records unanswered questions and resumes after restart. The same evidence remains readable from the CLI without a model. B01–B05 deliver that first workflow.

**Final outcome.** One bootstrap without a core checkout, a shared headless Kali environment, attributable defensive reviews, independent verification and private change reports. A live Blue manager, platform support, a real product assessment and permission to distribute are separate claims with separate evidence.

## Delivery order

All 19 implementation and readiness tickets through [B18, TICKET-112](../tickets/closed/TICKET-112-blue-pilot.md) are closed. B04A preceded manager integration. The [acceptance matrix](../BLUE-ACCEPTANCE.md) records the remaining platform and host claims. The [UCSOS handoff](../../guide/pilot-readiness.md) remains pending separate authorization. The repository pipeline owns the [ticket queue](../tickets/INDEX.md).

| Order | Work item | Requires | Demonstration |
|---|---|---|---|
| B01 | [Bind each review to a project, release and deployment](../tickets/closed/TICKET-094-blue-footprint.md) | Kit 1.2 and local 093 | Reopen a build deployed twice without conflating the releases. |
| B02 | [Show which defensive checks are callable in this project](../tickets/closed/TICKET-095-blue-capabilities.md) | B01 | Explain why a present utility is unavailable to this session. |
| B03 | [Record bounded Kali checks in the existing Docker project](../tickets/closed/TICKET-096-blue-worker.md) | B01, B02 | Run an offline check and reopen the project to find its receipt. |
| B04 | [Link project questions to evidence and resume interrupted work](../tickets/closed/TICKET-097-blue-ledger.md) | B01, B03 | Stop and resume without losing questions or repeating work. |
| B04A | [Enforce every agent and subagent assignment across hosts](../tickets/closed/TICKET-098-blue-enforcement.md) | B02, B03, B04 | Run the same review through Codex, Claude Code, OMP and a no-hook client. Reject the same skipped steps and premature closure. |
| B05 | [Run a manager-led review from the project folder](../tickets/closed/TICKET-099-blue-manager.md) | B02, B03, B04, B04A | Ask one question in the project and get a cited answer. |
| B06 | [Explain package metadata gaps and verify build identity](../tickets/closed/TICKET-100-blue-build.md) | B03, B04, B05 | Explain local package exceptions without changing original counts. |
| B07 | [Generate and validate offline software inventories](../tickets/closed/TICKET-101-blue-sbom.md) | B03, B06 | Generate an offline inventory and compare two approved releases. |
| B08 | [Verify supplied release records and license declarations](../tickets/closed/TICKET-102-blue-provenance.md) | B03, B06, B07 | Separate byte identity, producer trust and license declarations. |
| B09 | [Reconcile saved static and runtime analysis reports](../tickets/closed/TICKET-103-blue-reports.md) | B03, B04, B05 | Read static and runtime summaries without treating absence as a pass. |
| B10 | [Compare saved deployment metadata with approved policy](../tickets/closed/TICKET-104-blue-configuration.md) | B03, B04, B05 | Keep last week's staging record out of today's deployment decision. |
| B11 | [Review expiry dates on supplied public certificates](../tickets/closed/TICKET-105-blue-certificates.md) | B03, B04, B10 | Reassess a renewal window using only a saved public certificate. |
| B12 | [Evaluate saved tenant, session and audit test results](../tickets/closed/TICKET-106-blue-controls.md) | B04, B05, B06 | Compare signed controls and retain incomplete cases. |
| B13 | [Coordinate independent specialists and closing review](../tickets/closed/TICKET-107-blue-panel.md) | B04A, B05, B08, B09, B10, B11, B12 | Show who actually answered and which evidence each reviewer used. |
| B14 | [Verify corrections and reopen affected decisions](../tickets/closed/TICKET-108-blue-recheck.md) | B04, B12, B13 | Reopen one corrected part after a contradictory retest. |
| B15 | [Show changes and export a private evidence report](../tickets/closed/TICKET-109-blue-status.md) | B13, B14 | Answer what changed, who owns the next step and why. |
| B16 | [Package a single project with safe upgrades and recovery](../tickets/closed/TICKET-110-blue-kit.md) | B03, B04A, B05, B13, B15 | Restore a 1.2 project after a staged upgrade. |
| B17 | [Rehearse the full workflow on both supported architectures](../tickets/closed/TICKET-111-blue-acceptance.md) | B04A, B16 | Reproduce the entire fictional scenario and record native platform and host evidence. |
| B18 | [Verify an approved UCSOS pilot and record rollout decisions](../tickets/closed/TICKET-112-blue-pilot.md) | B17 | Decide product readiness and rollout separately on approved records. |

### Milestones and stop conditions

| Milestone | Finish line | Hold if |
|---|---|---|
| 1 · Usable project loop, B01–B05 including B04A | One project keeps its release context, enforces assignments across hosts, executes a real local check, states gaps and resumes. A provider-free brief is always available. | A missing hook lets an agent skip a prerequisite, or only a simulated tool or cached answer is visible. Live Blue acceptance remains separate if access is missing. |
| 2 · Build and release evidence, B06–B08 | BUILD can explain inventory exceptions, validate supported document profiles and distinguish build binding from reproducibility. | A producer claim alone satisfies a control, or a required validator is missing. |
| 3 · Deployment and control evidence, B09–B12 | Static and runtime report history, deployment policy, renewal dates and recorded control tests remain scoped to the correct release. | Evidence leaks across deployments or raw report content reaches a model. |
| 4 · Review and repair, B13–B15 | Specialists run their approved checks, explicit dissent survives, the closing review is independent and affected decisions are rechecked. | A conversation alone can close a case or a failed check disappears on restart. |
| 5 · Delivery, B16–B18 | Install, upgrade, roll back and reproduce the workflow on supported machines. Record the separate product pilot decision. | Required platform, live manager or product proof is absent for the claim being made. A held pilot cannot be described as a successful product review. |

### How a review runs

```mermaid
flowchart TD
    Start["Open project or resume"] --> Read["Read release, approvals and last accepted record"]
    Read --> Plan["Manager identifies unanswered questions"]
    Plan --> Work{"Any permitted work ready?"}
    Work -- Yes --> Ask["Assign the relevant role and evidence"]
    Ask --> Check["ScorchKit checks assignment, permissions, prerequisites and limits"]
    Check -- Permitted --> Kali["Kali measures the selected local data"]
    Check -- Missing or denied --> Gap["Record the reason and owner"]
    Kali --> Record["Record the result or failure"]
    Record --> Review["Specialist interprets the cited result"]
    Review --> Receipt{"ScorchKit accepts the required deliverable?"}
    Receipt -- Yes --> Ledger["ScorchKit updates coverage and history"]
    Receipt -- No --> Gap
    Gap --> Ledger
    Ledger --> Work
    Work -- No --> Close["Reconcile replies and report remaining gaps"]
    Close --> Stop["ScorchKit checks closure requirements and saves the decision or gaps"]
    Stop -- New evidence or changed release --> Read
```

A run ends when its criteria are satisfied, nothing eligible remains, the user stops it, or a time or operation limit is reached. A failed attempt consumes its allowance. An unchanged request is not fresh work. Reopen only relevant claims with a new supporting record. Record a blocked closing review explicitly. A completed meeting can still end with unresolved controls.

### What the operator can ask

| Prompt | Expected work | Acceptance evidence |
|---|---|---|
| “What belongs to this release?” | Load the owner declaration and compare release links with retained records. | Source, build, deployment, environment and unknown links remain distinct after restart. |
| “Which checks are actually available here?” | Compare this project, worker ID, policy, session and selected inputs with live discovery. | Name each callable operation and explain absent prerequisites. Never count PATH entries as agent tools. |
| “Check this release inventory and explain missing data.” | Run the worker, compare workspace and release records and ask BUILD only as needed. | Original counts remain intact beside a scoped explanation. |
| “Do our saved staging records meet this release policy?” | Compare approved header metadata, public certificate dates and saved test results for the named deployment. | A different environment, unsupported response class or missing record stays open. |
| “What changed and what still needs attention?” | Reconcile approved reports, controls, disagreements, prior decisions and corrections. | Clearly separate observations, opinions, verified changes and next owners. |

## Baseline after B01

The [ARM64 rehearsal](../pipeline/completed/blue-footprint.notes.md)
used a disposable 1.2 project and the unpublished 1.3 candidate.
Two components shared a build across consecutive deployments. A second
writer lost the race, the original snapshot survived rollback and a
restored inventory stayed a declaration until local measurement.
The original volume holds the release history. The inventory export
alone cannot recover it. The separate Kali checker reproduced its three
existing operations. Project-integrated checks and manager dispatch
remain open.

## Baseline after B02

The unpublished 1.3.1 project client and pinned ARM64 worker advertised two checks without a report and three with one. In an isolated Codex home all three calls succeeded without a model. A changed footprint or unavailable worker invalidated the session. B03 adds durable records for these calls.
See the [acceptance record](../pipeline/completed/blue-capabilities.notes.md).

## Baseline after B03

The unpublished 1.3.2 ARM64 project retained the original four inventory citations and replayed the same requests across restart. Each intentional new run created its own occurrence. The separately scoped package worker measured 80 installed records. Failed attempts supplied no application observation.
See the [acceptance record](../pipeline/completed/blue-worker.notes.md).

## Baseline after B04

The 1.3.3 ARM64 rehearsal proved one count from four questions and left tenant, session and audit controls open. Independent clients recovered the same decisions after restart, a stale parent lost the race, and an interrupted action retained its spent attempt. A component association is an operator declaration.
See the [acceptance record](../pipeline/completed/blue-ledger.notes.md).

## Baseline after B04A

The 1.3.4 ARM64 candidate enforced review assignments across CLI, direct service and stdio. Codex ran a bound check and submitted a cited reply. Claude Code connected and OMP discovered active tools. Native stop and child callbacks and provider turns remain unverified.
See the [acceptance record](../pipeline/completed/blue-enforcement.notes.md).

## Baseline after B05

The 1.3.5 ARM64 candidate completed the first manager workflow. Codex discovered and ran a granted check in two new fictional projects. CLI and MCP agreed after restart. Unconfigured, unavailable and declined reviewer reports remained separate. No live Daybreak Blue reading was requested or attributed.
See the [acceptance record](../pipeline/completed/blue-manager.notes.md).

## Baseline after B06

The 1.3.6 ARM64 candidate retained 606 original entries and 589 checksum fields while explaining 17 local exceptions in a synthetic workspace. The separate signed binding, metadata and inventory conflict decisions were exercised through the installed kit.
See the [acceptance record](../pipeline/completed/blue-build.notes.md).

## Baseline after B07

The 1.3.7 ARM64 candidate generated a deterministic private CycloneDX SBOM from a Cargo lockfile and compared flat inventories across declared builds. It distinguished profile failure from counting and explicitly held Syft, full SPDX validation and native AMD64.
See the [acceptance record](../pipeline/completed/blue-sbom.notes.md).

## Baseline after B08

The 1.3.8 ARM64 candidate verified public release statements from a disposable issuer, checked producer withdrawal and counted license declarations. The installed sqv rejected malformed metadata. Application OpenPGP, Cosign, REUSE and native AMD64 remain held.
See the [acceptance record](../pipeline/completed/blue-provenance.notes.md).

## Baseline after B09

The 1.3.9 ARM64 candidate reconciled the retained five-decision projection and fictional static and runtime summary metadata. Grouping required both review authorities. No independent coverage was inferred from a submitted claim.
See the [acceptance record](../pipeline/completed/blue-reports.notes.md).

## Baseline after B10

The 1.3.10 ARM64 candidate compared a single saved class and preserved disagreement with a separately pinned setting. The service refused old scope after changing deployment and policy. No HTTP request, service edit or formal control decision.
See the [acceptance record](../pipeline/completed/blue-configuration.notes.md).

## Baseline after B11

The 1.3.11 ARM64 project measured public DER and PEM dates under a fixed clock. A supplied public certificate is an operator declaration about a deployment. No network, chain or issuer verification occurred.
See the [acceptance record](../pipeline/completed/blue-certificates.notes.md).

## Baseline after B12

The 1.3.12 ARM64 project uses the original controls/v1 evaluator with explicit release and producer policy. Synthetic TENANT, BUILD and AUDIT passed. A failed sign-out kept SESSION open. No live accounts or provider interactions.
See the [acceptance record](../pipeline/completed/blue-controls.notes.md).

## Baseline after B13

The 1.3.13 ARM64 project recorded simulated formal opinions through real local CLI and MCP calls. Independent CLOSE and supplementary evidence were required. No claim of provider dispatch or trusted session attestation.
See the [acceptance record](../pipeline/completed/blue-panel.notes.md).

## Baseline after B14

The local ARM64 1.3.14 candidate retains signed corrections, partial outcomes, manager exceptions and post-closure contradictions. The two-part rehearsal used synthetic signatures and project-local history. Actual repairs and product assertions remain outside this exercise.
See the [acceptance record](../pipeline/completed/blue-recheck.notes.md).

## Baseline after B15

The 1.3.15 ARM64 candidate compared private release evidence, showed stopped work and refused stale or withdrawn exports. Chrome at 320 pixels in both color modes and the isolated tmux viewer exercised approved displays without a live reviewer.
See the [acceptance record](../pipeline/completed/blue-status.notes.md).

## Baseline after B16

The local 1.3.16 ARM64 kit includes the pinned worker. The clean CLI used no account, OMP, tmux, local Rust or core checkout. Separate client probes, offline inventory, restart, upgrade and rollback were exercised in temporary profiles. Native AMD64, live manager support and publication remain held.
See the [acceptance record](../pipeline/completed/blue-kit.notes.md).

## Baseline after B17

The [local acceptance matrix](../BLUE-ACCEPTANCE.md) records the 1.3.16 candidate, 91 ticket requirements and nine program cases. One synthetic application retained independent evidence and open questions through restart, correction and a later contradictory receipt. Native AMD64, live Blue, unobserved Claude calls, product decisions and publication remain separate holds.
See the [acceptance record](../pipeline/completed/blue-acceptance.notes.md).

## Baseline after B18

The [private pilot handoff](../../guide/pilot-readiness.md) leaves UCSOS pending. Signed fictional records exercised exact scope, replay, unknown history, changed inputs, independent retests and separate confirmation. Local deployment, live manager use and distribution remain on hold. See the [acceptance matrix](../BLUE-ACCEPTANCE.md) for client and architecture results.
See the [acceptance record](../pipeline/completed/blue-pilot.notes.md).

## Starting point

This section describes the installed baseline before B01. See
[the latest decision](#baseline-after-b18) for the current handoff.

The owner wants one ScorchKit implementation, one project per application and
a shared Kali environment. The agent the user starts selects the workflow.
Starting another agent in UCSOS should preserve the project's identity,
approved context and review history. Today the installed
[Kali project](../../../integrations/defense/README.md) can check a saved inventory.
The [core review ledger](../../architecture/exploration-ledger.md), the
[specialist panel](../../guide/specialist-review.md) and this project are separate.
The new project does not automatically dispatch that panel or save a ledger.
The existing OMP rehearsal is compatibility evidence for the older workflow.

## How the project works

### What ScorchKit should know about UCSOS

The project is the application. A defensive review can concern a particular
source revision, build, deployment, configuration or control. A file supplies
evidence for the review. A chat session is one way to work on it. Neither
defines the lifetime of the project.

Use two linked views, following the distinction in the
[ARTEX comparison](../../architecture/artex-clean-room-port.md#what-artex-is).

| View | Question | Example information to retain |
|---|---|---|
| Project footprint (asset graph) | What belongs to UCSOS and how do we know? | Owner-declared components, source revision, build identity, deployment environment, approved configuration and the records connecting them. Preserve unknown links. |
| Review history (exploration graph) | What have we established about this release? | Goal, question, applicable control, evidence, decision, outstanding work and what changed since the previous review. |

The footprint persists across reviews. Each review has its own scope,
purpose and evidence. The project view can group several such reviews without
combining their proof. Source, inventory and runtime reviews retain their
distinct [task bindings](../../architecture/exploration-ledger.md#bind-a-task-to-a-saved-ledger).
Being part of the project provides context only. Permissions remain explicit.

### Example of one defensive review

This is an illustration. No UCSOS code, deployment or server was examined.

1. **Understand the release.** Start from the owner's project description,
   build records, deployment record and approved baseline. Record what
   connects source revision A to build B and staging deployment C. If the
   deployment identity is missing, keep the link unconfirmed.
2. **Choose the questions.** Which source review applies to A? Which
   inventory describes B? Does the supplied response record for C meet
   the project's agreed response-header policy? Track separate answers.
3. **Check the evidence.** BUILD can compare the build record and inventory.
   A proposed configuration reviewer compares the approved baseline with
   the saved response metadata. A source setting describes intent. A saved
   runtime result describes the deployment and response it actually covers.
4. **Decide what is missing.** Suppose the only response record belongs
   to the previous staging deployment. Keep it as history. Mark the current
   question open and request the corresponding evidence for C. If that
   evidence differs from policy, record the discrepancy and its owner.
5. **Reassess after a change.** On a configuration-only redeploy, revisit
   the affected runtime claims. Keep existing build conclusions only where
   the unchanged build and applicable policy are established. If a new
   response meets policy, close that particular question. Leave unrelated
   questions and other environments at their actual coverage.

The manager should be able to answer “What changed since yesterday?” with
the release identity, measurements, decisions, remaining uncertainty and
the next useful action. Stop when the applicable questions are answered or
no eligible work remains. Resume when relevant evidence or scope changes.

### Who does what

| Participant | Job | What the user sees |
|---|---|---|
| Operator | Name the project, revision, questions, approved inputs and audience. | What is in scope and what can be shared. |
| Blue Team manager | Prefer a Codex session with verified Daybreak Blue access. Start from the current footprint, assign relevant questions, reconcile answers and explain the next decision. | What changed, what ran, what is missing, who owns the next step and when to stop. |
| ScorchKit | Check permissions and available tools, bind evidence to a revision, compute coverage and keep the history. | A reproducible result even if the chat ends. |
| Kali worker | Run the specific local checks exposed to that project. | Tool name, measured values, input citation and any failure. |
| BUILD specialist | Compare declared package data with the expected build records. | Missing declarations and any unverified build identity. |
| EVIDENCE reviewer (proposed assignment) | Reconcile supplied code and runtime reports by producer, release and completion. | Duplicates, disagreements and material lacking scope or provenance. |
| Configuration reviewer (proposed) | Compare approved configuration policy with supplied evidence for the named deployment. | Which expectations match, differ or still lack current evidence. |
| TENANT specialist | Read supplied test results for expected permissions across organizations. | Which required allowed and denied cases were recorded. |
| SESSION specialist | Read existing lifecycle tests for the same session before and after sign-out. | Whether the expected outcomes were recorded. |
| AUDIT specialist | Compare expected events with approved, redacted records. | Which events have attributable evidence. |
| Closing reviewer | Reconcile the independent readings after the required replies arrive. | Agreements, disagreements and open questions, separate from the measurements. |
| Product owner or maintainer | Correct the source record or build, then provide a new revision and independent evidence. | Which specific claim changed and why. |

These are roles. An inventory question should start with BUILD alone.
Keep unrelated controls unexamined unless the plan requires them.
When the formal panel is used, respect all applicable assignments and its
separate closing step. Use [host readiness](../../architecture/host-readiness.md)
before claiming any role or tool actually ran.

### Which checks each agent can request

The role mapping below is proposed. The current Codex project exposes three
inventory actions to the client. It does not enforce a per-specialist tool
catalog yet. Each future assignment needs an approved project, purpose,
revision, operation and input. Record a receipt for each actual call.

| Role | Check to request through ScorchKit | Stop or pass the question back when |
|---|---|---|
| Manager | Read project changes, check tool availability, request the next eligible review and summarize receipts. | No eligible work remains, permission expires or the budget ends. |
| BUILD | Use `inventory_scan`, `inventory_review` and `report_verify` where available. Compare workspace declarations, SBOM, build and producer evidence under B06–B08. | Input identity, issuer or build linkage is unknown. Explain the missing link. |
| EVIDENCE | Reconcile a bounded saved report and compare it to its source digest under B09. | Scope, producer, completion or provenance is ambiguous. |
| CONFIG | Compare selected deployment records to policy and review supplied certificate dates under B10–B11. | The environment differs, a capture is partial or the observed deployment is stale. |
| TENANT | Request the TENANT case evaluation for approved saved organization-boundary results under B12. | A required decision, issuer or case is absent. |
| SESSION | Request the SESSION evaluation for supplied lifecycle test results under B12. | The required sequence or context cannot be established. |
| AUDIT | Request the AUDIT evaluation for recorded event completeness, attribution and redaction under B12. | A required event is missing, unverifiable or outside the window. |
| CLOSE | Read the formal decision, source count, disagreements and remaining assignments under B13. | A required reviewer has no reply or the record conflicts. Explain the gap without overriding the decision. |

Independent repair verification in B14 requires a different authorized verifier
from the change author. A formatter can render the accepted record. It cannot
issue a verification result. The manager may request a check directly while
an agent session is unavailable. The check must have its own authorization
and cannot be counted as a missing specialist reply. A refused request stays
closed to retries.

### Three steps that repeat within the project

1. **Check one fact.** The manager asks a bounded question. ScorchKit shows
   what this session can call. An authorized check returns a measurement and
   citation, or a reason it could not run. The host preserves the original.
2. **Review the decision.** Assign only the open questions with relevant
   evidence. Record each opinion separately. ScorchKit compares the evidence
   with the stated criteria. Ask for the specific missing record or stop with
   a gap. Two readers of one report still have one source.
3. **Recheck a change.** After the owner supplies a changed input, retain the
   prior result, check what changed and repeat the affected work. Carry a new
   revision under its own identity. Reopen a previously resolved question only
   with fresh qualifying proof. Stop when the scoped criteria are met or when
   evidence, permissions, time or available work run out. Never spin on the
   same report waiting for a more favorable answer.

ScorchKit borrowed the idea of an investigation history from ARTEX. The
[port map](../../architecture/artex-clean-room-port.md) describes the separation.
The ledger holds a goal, a testable question, proposed work, facts, supporting
records, hints and uncovered areas. It can list the next ready work. The host
must still arrange it and ScorchKit must authorize it. A chat response is a hint.
An external summary needs its own origin and proof checks. Neither can silently
become a first-party measurement.

### What a repeat actually changes

On 21 December 2026 the local rehearsal exercised all three installed MCP
operations on the fictional CycloneDX example and two temporary variations. The values
below are observations. The last column illustrates the proposed manager decision.

| Input | Versions | Fingerprints | Own report | Citation prefix | Next decision |
|---|---:|---:|---|---|---|
| Original | 0 of 2 | 0 of 2 | Matched | `e762b537b7eb` | Ask BUILD for both fields. |
| Both versions added | 2 of 2 | 0 of 2 | Matched | `3f4c2c60113e` | Keep just the fingerprint question open. |
| Fictional fingerprints added | 2 of 2 | 2 of 2 | Matched | `03f3e08bdbfe` | End the field-presence check. Authenticity remains unknown. |

Both changed inputs failed against their predecessor's report. The original files
were untouched. Matching a report answers whether it reproduces. A present
fingerprint does not verify a package. The example did not call any model or
write an ARTEX ledger. The [earlier panel rehearsal](../../guide/foundation-rehearsal.md)
separately demonstrated an interrupted review and reopening after contradictory evidence.

### A real BUILD question from this checkout

Are any registry entries missing a checksum in this revision of ScorchKit's
own Cargo.lock? An offline `scorchkit-defense scan Cargo.lock --format cargo_lock`
counted 606 packages, 606 versions and 589 checksum fields. The saved report
matched a fresh measurement. Its citation begins with `9c4bcfdc6d55`.

The aggregate count alone leaves 17 unexplained exceptions. A separate local
comparison found that all 17 entries lacked a source field. Their names and
versions exactly matched the full set of 17 local members returned by
`cargo metadata --format-version 1 --no-deps --locked --offline`. No other
entry lacked a checksum. The manager can resolve the question about declared
checksums for registry entries and retain the exceptions in the record.
The underlying field count stays unchanged. Package contents, origin and the
running release remain unverified. This was a manual comparison on the Mac.
The Kali tools alone do not classify local workspace members today.

### One project and shared Kali environment

The owner's design places Codex and OMP in the same ScorchKit implementation
with the same project and Kali environment. Choosing an agent selects its
workflow. This proposal covers Blue Team work. Starting a different session
does not grant new permissions or expose another session's credentials.
Approved evidence from the project or CI can inform multiple reviewers.
Each reviewer receives the approved excerpt and a reference.

Keep the original privately. Record project, revision, producer and version,
input and report digests, run completion, declared scope, exclusions and source
time if known. Differentiate absent, malformed, partial, empty and completed
records. Do not transfer arbitrary report text, URLs, request bodies or secrets
to a model. Keep opinions linked to the exact report and reviewer. Treat all
file contents as data. The same report can support multiple reviews without
counting as multiple independent observations.

Use [Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak)
as the preferred manager context in an approved Codex session. Defense Factory
workspace connectivity alone cannot verify that context. The access check
observed a connected workspace and no individual program grant. Recheck at
use time. For unavailability, retain the offline result and let the operator
select an approved reviewer for a separate permitted assessment. A policy
denial ends that request. Keep the reason and unanswered question. No
automatic provider retries or silent substitutions.

## Architecture and handoffs

**Workflow enforcement.** [B04A](../tickets/closed/TICKET-098-blue-enforcement.md) puts review
rules in ScorchKit. Host adapters can restore context and report events.
ScorchKit checks each manager, specialist and nested subagent at the service
boundary, including calls that arrive without a hook. Ending a session can
leave work unfinished. Only validated results can satisfy an assignment.
An authorized reviewer can resume in another host without acquiring the
previous reviewer's permissions.

**Project and records.** Reuse the existing [project service](../../../integrations/project/runtime/src/main.rs), its isolated database and host client. Extend the schema with versioned project relationships, questions, receipts, assignments and decisions. Store each new item under the authenticated project and parent revision. Keep raw inputs independently under operator control. A citation can appear under more than one project and never supplies ownership by itself.

**Kali and MCP.** The host chooses a permitted input and a typed operation. The host launches the pinned worker locally. Worker output is validated before entering the project's history. The manager sees only allowed tools and approved summaries. The database and compiler remain separate services within the project. A shared environment can use short-lived worker instances. No agent needs a Docker socket, shell command field or credentials inside the worker.

**Core and agents.** The [exploration ledger](../../architecture/exploration-ledger.md) retains the review state. Core accepts or rejects evidence and owns the formal result. The host owns model choice and distinct sessions. The evidence reviewer handles already-generated [SARIF reports](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support), including compatible [runtime exports](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/). Keep formal controls and supplementary comparisons separate until a versioned policy explicitly says otherwise.

| Record | Minimum identity and content | Change that requires reconsideration |
|---|---|---|
| Project snapshot | Project, component, source, build, environment, deployment, declared relationships and source of each assertion | A new revision, changed link or unverified parent |
| Review plan | Snapshot, selected questions, required cases, exclusions, authority, policy, expiry and limits | Scope, policy, release or permission change |
| Attempt | Request ID, approved operation, worker and tool identity, limits, outcome, time and reason | Missing receipt, timeout, interrupted attempt or different tool identity |
| Observation | Exact source, subject, input digest, producer, measurement, timestamp and citation | Changed artifact, invalidated producer or outdated observation |
| Interpretation | Assignment, role, model if used, authorized excerpt, reply state, reasoning and references | Changed brief, superseded assignment or withdrawn disclosure |
| Decision | Criterion, supporting proof, state, owner, reason, prior decision, expected next evidence | New proof, superseded policy, withdrawal, contradiction or expired exception |

### What to reuse

| Already in the repository | Integration work still required |
|---|---|
| The [project kit](../../../integrations/project/template/docs/architecture.md) has project identity, a private database and a report builder. | Add release relationships and scoped Kali execution. Support selecting a Blue session without OMP or a second installation. |
| The [local checker](../../../integrations/defense/README.md) has a working ARM64 inventory measurement and three project-local tools. | Bind it to the project's history, expand typed operations and test native AMD64. |
| [Core review skills](../../../.agents/skills/scorchkit-manage-review/SKILL.md) cover management, four control specialists, closing and saved-record review. The [project template](../../../integrations/project/template/.agents/roles/README.md) includes six OMP role files including report authoring. | Package approved Blue role instructions with the project. Add CONFIG and a separate saved evidence assignment. Keep formatter authorship separate from evidence and review authority. |
| [Control reviews](../../guide/control-reviews.md) and [the foundation rehearsal](../../guide/foundation-rehearsal.md) cover signed cases, deadlines, disagreements, recovery and repair on fixtures. | Connect them to the same project revision and exercise real authorized reads. A successful prior fixture cannot certify UCSOS. |
| The [installed utilities and package shortlist](INTAKE-blue-capabilities.md#verified-inventory) give a measured starting point. | Admit each utility by version, platform, fixed input and result contract. Keep missing tools visible as gaps. |

### What changes on the next run

| Event | Preserve | Reassess |
|---|---|---|
| Same inputs and permissions after restart | Receipts, source citations, completed work and remaining limits | Only pending eligible work |
| New deployment, same verified build | Release-independent build observations | Deployment-specific settings, runtime evidence and the active environment |
| Different build, same commit | Prior build history and source facts still linked to that commit | Inventory, provenance, deployment linkage and dependent decisions |
| New reviewer opinion on unchanged data | Source count and measurements | Commentary and disputes only |
| Policy, trust, retention or expiry changes | Historical decision and its original context where retention permits | Current admissibility, disclosure and any dependent pass |
| Missing or ambiguous relationship | Both records and the reason for uncertainty | Affected questions stay unresolved until the link is established |

## Acceptance for every ticket

1. Use the linked intake to create one active ticket only after the prior ticket is archived and its final gate matches. The planning drafts reserve no numbers. Confirm plan and design, including the affected files, scope, policy decisions, negative tests and rollback procedure. Preserve an independent backup before any real upgrade.
2. Identify which project behavior the user can exercise. Record a successful public call and an adverse case. Assert the returned values, observed tool identity, stored state, limits and audit trail. Use public integration or end-to-end tests. Each new operation must classify its effects, enforce grants in code and preserve the original observations.
3. For a utility, record the source, version, license, integrity evidence, supported architectures, required inputs, network behavior and exact output bounds. Exercise malformed, over-limit, missing, denied, interrupted and wrong-scope cases. No unreviewed update checks, arbitrary programs, hidden downloads or general network access. Keep the installed single-file defaults in force until an independently bounded new input is approved.
4. For a reviewer, name its one question, approved inputs, callable checks, reply schema and stop rule. Distinguish requested, dispatched and observed work. Compare CLI and MCP results after restart. Keep unavailable readings open and never treat agreement as additional proof.
5. Perform separate correctness, security, data integrity and simplification reviews. Record fixes and accepted tradeoffs. Run `just check`, the component's own suites and `just validate` with the required dependencies. Complete and archive via the pipeline, run `just validate` again and confirm `bash bin/pipeline.sh receipt`. Do not count an unrun platform or a simulated client as live acceptance.
6. Update the baseline, roadmap links including moved ticket references, user guide, change log and knowledge record at completion. Keep signed historical kits immutable. Public distribution and operator deployment require their own authorization.

### Release evidence to keep

- A versioned architecture and tool matrix with tested image and program identities, feature exclusions and the backup and restore result.
- A before and after fictional project, expected decisions, role assignments, actual tool receipts and deterministic replay after loss of a session.
- Separate verdicts for local review without a model, approved live Blue use, native ARM64 and AMD64 support, a private UCSOS pilot and publication readiness. Each absent result names the specific remaining dependency.
- A private pilot handoff that lists project scope, record freshness, unresolved questions and owners. Keep private evidence and identifiers out of this repository.

## Program acceptance scenarios

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a manager opens a project, ScorchKit shall show the callable tools for that session separately from available source code. | Compare discovery with and without a bound report and with a missing service. |
| REQ-002 | When an operator supplies a saved summary, ScorchKit shall present its verified scope, reported counts and unknowns without disclosing raw text. | Compare fictional static and runtime records with missing, malformed, duplicate, incomplete, wrong-revision and empty inputs. |
| REQ-003 | When two reviewers read one approved record, ScorchKit shall preserve both attributed opinions and count the source once. | Replay two conflicting interpretations and verify unchanged evidence. |
| REQ-004 | When a reviewer is unavailable or declines, the manager shall retain the distinct reason and open assignment. | Simulate a timeout, access denial and explicit decline with no external retry. |
| REQ-005 | When input changes, ScorchKit shall preserve the prior decision and require matching evidence before reassessment. | Replay the three fictional inventories and both stale comparisons. |
| REQ-006 | When no eligible work remains, the manager shall stop and identify every missing prerequisite. | Restart a review with a missing record and confirm it makes no duplicate requests. |
| REQ-007 | When another approved reviewer opens the same project, ScorchKit shall restore the project footprint and review history within that reviewer's permissions. | Reopen a synthetic project in two sessions and compare the approved facts and unresolved questions. |
| REQ-008 | When only a deployment changes, ScorchKit shall distinguish superseded deployment evidence from still-applicable build evidence. | Use one build and two deployments, then repeat with an unknown build identity. |
| REQ-009 | When evidence from a different environment is supplied, ScorchKit shall leave the current environment's control unanswered. | Supply a staging record for a production question. |

## Scope notes

- In scope are passive local checks, evidence quality, provenance, report
  comparison and independent defensive review. Use the existing authorization,
  audit, time, size, isolation and redaction boundaries.
- This candidate changes no installed software, model configuration, published
  kit or OMP behavior. It adds no scanner launch, target probing, general shell
  access or cross-provider forwarding. Implementation requires a confirmed ticket.
