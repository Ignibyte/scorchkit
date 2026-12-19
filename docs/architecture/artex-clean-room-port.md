# ARTEX clean-room research and ScorchKit port map

**Status:** source research complete for TICKET-036  
**Research date:** 2026-12-04  
**Implementation rule:** concepts may inform original ScorchKit design; ARTEX code, prompts,
schemas, migrations, and text are not copied or translated

## Sources and method

The requested private or local fork was not present in the mounted projects and no ARTEX fork was
visible to the authenticated GitHub account. Research therefore used two current public
continuations, pinned so later readers can reproduce the comparison:

| Source | Pin | Purpose |
|---|---|---|
| [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX/tree/490b4e68310ab28babc52a3db6db1a1b4e7117ed) | `490b4e68310ab28babc52a3db6db1a1b4e7117ed` | Main maintained architecture, data model, planner/worker loop, coverage, execution isolation, evidence, and UI |
| [`failsafe-security/artex`](https://github.com/failsafe-security/artex/tree/388b1a38c17750215baae8286a6851474b25d116) | `388b1a38c17750215baae8286a6851474b25d116` | Independent English fork, source-import audit, and documented hardening differences |

The repositories were shallow-cloned into a disposable temporary directory and inspected as text.
No ARTEX binary, container, script, prompt, agent, scanner, proxy, browser, or test was executed.
The review covered the public architecture and security documents, package layout, current graph,
planner, worker, hypothesis, coverage, budget, finding, traffic, sandbox, and orchestration source,
and the FailSafe source-import audit. This is an architectural study, not an assurance assessment
of ARTEX or its release artifacts.

ARTEX is AGPL-3.0. ScorchKit is MIT. Direct code translation could create a derivative licensing
obligation and would also import assumptions that conflict with ScorchKit's constitution. This
ticket therefore uses clean-room behavior and concept analysis only. A future request to port
literal code needs a separately established license right and a new reviewed scope.

## What ARTEX is

ARTEX is a self-hosted agentic penetration-testing platform. Its current public continuation is a
Go server with an embedded Next.js client and PostgreSQL. It coordinates several LLM roles around
real tools and stores both the target inventory and the investigation history. The runtime is not
just a scanner wrapper: a planner proposes bounded work, workers claim it, tool output and findings
are written back, and state changes can trigger another planning round.

The core distinction is between two linked views:

```text
asset graph                         exploration graph
what the system knows exists        what the assessment tried and learned

company / domain / host             goal
service / application               hypothesis
endpoint                            intent
                                     fact / finding / hint
          \                         /
           ----- typed anchors -----
```

The asset graph is shared across tasks. The exploration graph is task-local and records lineage.
ARTEX derives coverage by combining agent-written risk-area rows with machine-observed assets and
findings. It explicitly treats an unrecorded risk area as unexamined rather than clean.

## Runtime flow

The observed control loop is:

1. A task creates or selects goals, scope, constraints, an exploration record, and optional asset
   context.
2. One planner loop reads the current graph, coverage, open goals, persistent planning list, and
   worker changes.
3. The planner creates hypotheses and intents. A frontier holds work that is ready for workers.
4. Concurrent workers claim intents through leases, run tools, and record facts, findings, traffic,
   and activity.
5. The database write wakes or informs the planner. Quiet-state detection suppresses redundant
   rounds while unchanged work remains active.
6. Goal proof and task completion depend on recorded results rather than a chat conclusion alone.
7. A retest role can revisit findings while preserving original evidence and history.

Current ARTEX adds several controls around this loop:

- task, planner, and worker token/turn budgets with a reserved wrap-up allowance;
- task and intent pause, cancel, kill, and lease recovery;
- target and command interception rules plus human decisions;
- per-target request pacing and backoff;
- framing of tool results as untrusted data for the model;
- disposable task workers and a separately controlled egress path;
- traffic capture and finding-to-request/response links;
- explicit hypothesis close/reopen records and negative-result guards;
- current coverage plus append-preserved coverage history;
- shared search over prior worker traces;
- optional skills, MCP servers, browser automation, human handoff, and side questions.

## Package and responsibility map

The public Go tree separates responsibilities by package, although the server remains a monolith:

| ARTEX area | Responsibility | ScorchKit comparison |
|---|---|---|
| `agent` | Planner, worker, goal, hypothesis, fact/finding tools, model provider, budgets | ScorchKit has typed host/model roles but had no general exploration ledger before TICKET-036 |
| `db` | Tasks, assets, exploration nodes/edges, coverage, findings, traffic, usage | ScorchKit has stronger canonical finding/evidence, job, triage, and attack-path stores |
| `server` | HTTP API, task manager, engine loop, worker lifecycle, SSE | ScorchKit control/MCP/CLI adapt one provider-neutral service and job lifecycle |
| `traffic` / `evidence` | Recording proxy, replay, request/response binding | ScorchKit has bounded DAST evidence and digest-bound HAR/manual import; no general MITM service |
| `intercept` / `guard` | Tool approval, argv and target gates | ScorchKit policy authorizes canonical target/capability/effect at engine boundaries |
| `sandbox` / runner / egress | Disposable workers, resource limits, scoped network path | ScorchKit owns bounded processes, platform cleanup, extension isolation, and policy-owned network clients |
| `llmpool` / `llmrec` | Provider rotation, health, usage, wire records | ScorchKit resolves one exact model per role, requires evaluation, and does not silently substitute |
| `report` / web | Findings, task graphs, coverage, traffic, operator control | ScorchKit has reports, conversation views, and a separate optional console client |
| `skills` / MCP | Agent playbooks and tools | ScorchKit uses provider-neutral core contracts and a host-managed optional plugin |

## Data and evidence model

ARTEX's exploration rows use flexible payloads whose semantic type is carried by node kind and
payload fields. Relations express goal-to-intent and intent-to-output lineage. More recent source
adds explicit hypothesis records and coverage rows. Findings can bind captured traffic and assets.

The useful ideas are:

- keep investigation progress separate from the target inventory;
- keep why work was attempted as well as what it returned;
- make negative results explicit instead of inferring them from absent findings;
- preserve exact references from a conclusion to the tool result or traffic that supports it;
- keep closed hypotheses closed unless new evidence and a reason justify reopening;
- allow concurrent work only through a durable claim/frontier model;
- distinguish a completed run from a timeout, pause, failure, or budget settlement.

ScorchKit should not reproduce ARTEX's flexible record authority. A ScorchKit fact must cite an
existing typed scanner-proof identity. Model and host analysis can appear only as labeled hints.
Finding links point at immutable canonical findings rather than creating parallel findings inside
the graph.

## Authorization and execution comparison

ARTEX contains several layers of scope, approval, command matching, worker isolation, and egress
control. The public security policy also documents residual gaps and modes where a configured
allow-list may be absent. The public architecture distinguishes target-gate decisions from the
worker network path.

ScorchKit's required invariant is stricter and simpler: every effect is denied unless an
`Engagement` allows the canonical target, capability, and effect class. Redirects, derived names,
DNS answers, credentials, local paths, and subprocesses re-enter that enforcement. A prompt,
graph, host approval, or target registration is context only.

Consequences for the port:

- an exploration intent is never executable by itself;
- target references are opaque identities, not URLs or network permission;
- capability and effect values are requirement inventory, not authorization results;
- no shell command, payload, credential, request body, executable path, or arbitrary tool
  configuration belongs in the exploration contract;
- a future dispatcher must resolve every reference and repeat normal ScorchKit policy checks;
- autonomous goal progression must not bypass the existing job cancellation, audit, evidence, and
  process-owner contracts.

## Model behavior comparison

ARTEX supports multiple provider profiles, ordered failover, and optional worker rotation. Planner,
worker, main, goal, and retest roles can use model configuration and tool prompts. Shared trace
search lets later workers recover observations that were not promoted to formal facts.

ScorchKit deliberately does not copy that resolution behavior. Its model-analysis service binds
one exact provider/model per role, requires a complete evaluation key, and reports unavailable
instead of substituting another model. Model output is labeled interpretation, not evidence or
authority.

The exploration ledger therefore has no provider selection, prompt, transcript, or model call. A
model-analysis identity may support a hint, but it cannot prove a fact, close a coverage key, or
move an attack path. Formal facts use scanner-proof reference kinds. This preserves useful planner
observability without trusting the planner.

## Findings, retest, and coverage comparison

ARTEX binds findings to assets and captured traffic, supports verification levels and statuses, and
has a retest workflow. Its coverage ledger records a surface, risk area, outcome, evidence text,
reason, worker, and intent. Required classes without a row remain unexamined. Budget, timeout,
pause, and failure affect completeness.

ScorchKit already has stronger canonical records for these outcomes:

- `FindingRecordV2` preserves scanner provenance and immutable evidence;
- attack paths distinguish suspected, reachable, reproduced, mitigated, and regressed states;
- finding triage is append-only and preserves disagreement;
- application-pentest and DAST assessments own typed coverage gaps;
- job attempts retain cancellation, recovery, lineage, and committed module evidence.

TICKET-036 adds only a cross-work coverage view. It keys coverage by exact surface and risk area,
requires explicit proof for positive and negative tested outcomes, requires a reason for ruled-out
or non-applicable decisions, and keeps follow-up as a gap. It does not change any finding or attack
path.

## Recursive improvement

The current ARTEX research document describes three conceptual loops: within-task improvement,
cross-task lessons, and possible future harness changes. The public source says automatic harness
adoption is not implemented and proposes owner approval, held-out benchmarks, immutable safety
surfaces, rollback, and bounded edits for any future version.

ScorchKit does not port recursive improvement in this ticket. The repository already treats model
output as non-authoritative and delivery changes as ticketed, inspected, gate-backed work. Any
future lesson system must preserve those boundaries, use deterministic evaluation, and cannot edit
policy, evidence rules, safety gates, or its own acceptance criteria.

## Source and deployment risks observed

This review did not validate ARTEX security. The public materials themselves identify important
operational considerations:

- the platform can run high-impact offensive tools and should be treated as privileged assessment
  infrastructure;
- a public console, worker, proxy, database, browser, or MCP endpoint materially expands attack
  surface;
- captured traffic, credentials, model requests, browser profiles, CA keys, and task archives are
  sensitive;
- command approval is not the same as network containment;
- same-UID processes and writable task workspaces create residual isolation questions;
- proxy and browser paths need their own enforcement analysis rather than inheriting shell claims;
- public forks and source-built releases are not equivalent to third-party images or binaries.

The FailSafe repository's source-import audit reports no malicious code in its reviewed source
range and explicitly excludes prebuilt upstream artifacts. That report is useful fork context, not
evidence about other repositories, images, binaries, later commits, or the two pins as a whole.

## Concept disposition

| ARTEX concept | ScorchKit disposition | Reason |
|---|---|---|
| Separate asset and exploration graphs | **Port the exploration side**; reuse existing target/finding/evidence stores | Avoid a second asset or finding source of truth |
| Goal → hypothesis → intent → fact/finding lineage | **Implemented in TICKET-036** | Missing provider-neutral audit seam |
| Evidence-backed close/reopen hypothesis history | **Implemented in TICKET-036** | Prevent repeated dead-end variants and preserve why state changed |
| Deterministic concurrent frontier | **Implemented as inert derivation** | Useful planning contract; execution must remain elsewhere |
| Explicit negative coverage and unexamined classes | **Implemented in TICKET-036** | Absence of findings is not assurance |
| Planner/worker multi-model runtime | **Do not port into core** | Host/model choice stays outside engine authority; exact model roles already exist |
| Shell, browser, and arbitrary tool loop | **Reject as a generic core surface** | Conflicts with closed adapter inventory and effect enforcement |
| Command interception rules | **Do not replace ScorchKit policy** | Command approval does not authorize targets, DNS, redirects, credentials, or effects |
| MITM proxy service and generated CA | **Defer; use existing HAR/manual evidence today** | Large credential, TLS, storage, and deployment surface |
| Shared raw worker trace search | **Defer; prefer typed evidence/fact references** | Raw traces are untrusted, secret-bearing, and prompt-injection capable |
| Target noise governor | **Candidate later executor policy** | Useful, but must be engagement-owned and aggregate across all network paths |
| Provider rotation/failover | **Reject silent substitution** | Exact role readiness and evaluation are intentional ScorchKit guarantees |
| Finding retest | **Reuse attack-path verification and triage** | Already append-preserved and evidence-bound |
| Disposable workers and egress proxy | **Reuse owned processes/extensions; evaluate task containers separately** | A new isolation backend needs capability, audit, cleanup, and platform qualification |
| Task graph and coverage UI | **Defer until storage/control contracts exist** | Frontends remain optional clients and never own state |
| Cross-task lessons / harness improvement | **Defer with strict evaluation and owner approval** | Cannot self-authorize or alter safety/evidence boundaries |

## Rust implementation in validation

TICKET-036 implements `scorchkit.exploration-ledger/v1` in original Rust. The contract contains:

- bounded goals with proof references;
- evidence-backed append-preserved hypothesis transitions;
- inert intents with dependencies and explicit capability/effect requirements;
- evidence-backed facts, canonical finding links, and provenance-labeled hints;
- a closed relationship vocabulary and exact source/target matrix;
- explicit coverage requirements, entries, gaps, and run-aware completeness;
- a deterministic ready frontier and explicit exclusion reasons;
- canonical normalization, secret redaction, resource bounds, stable identity, and independent
  validation after deserialization.

The Rust library records reviewed decisions and derives the remaining work. Its snapshots can
travel through the existing team report API. TICKET-036 is still in release validation.

## Recommended follow-on sequence

Later work should remain separate tickets in this order:

1. Persist immutable snapshots and transitions under one project/run identity with exact raw-column
   parity and append-preserved history.
2. Add provider-neutral control queries and commands for ledger inspection and reviewed updates;
   resolve every target/finding/evidence reference transactionally.
3. Project a read-only graph and coverage view through MCP and optional clients.
4. Add a host coordinator that can propose intents but must bind each dispatch to an existing
   ScorchKit operation and fresh engagement decision.
5. Connect deterministic job/module outcomes back into facts and coverage.
6. Evaluate an engagement-owned aggregate network-noise policy across native HTTP, external tools,
   browsers, callbacks, extensions, and redirects.
7. Consider benchmarked cross-run lessons only after provenance, expiration, conflict, poisoning,
   rollback, and owner-approval contracts exist.

Each follow-on must preserve the central rule: the exploration graph can explain and narrow work;
it cannot create authority or evidence.

### Acceptance criteria for save and resume

A reviewer should be able to close ScorchKit, reopen the same project and see the last
committed review, including open questions, evidence references and earlier decisions.
Use the following cases to qualify the PostgreSQL adapter through its public entry points.

The existing team API can archive each immutable review as an encrypted report and reopen it by
object ID. A two-process integration test saves a paused review, restarts the service, resumes the
review from the downloaded bytes and retrieves both versions by ID. The
[named review revisions intake](../planning/intake/INTAKE-saved-review-revisions.md)
tracks implementation of the named-run and revision requirements below.
See [Save and reopen one snapshot](exploration-ledger.md#save-and-reopen-one-snapshot).

| Case | Expected result |
|---|---|
| Restart | A new process reads a committed revision using the project and run IDs. Its ledger identity, recorded reasons and coverage match the saved review. |
| Two reviewers | Both start at the same revision and submit different edits. One edit commits. The other receives a conflict and can read the winning revision. |
| Lost acknowledgement | Retrying the same document against the same parent revision returns the original revision, including after another edit has committed. History gains no duplicate row. |
| Interrupted save | The writer disconnects before commit. Reopening the review returns the prior head and its complete history. |
| Project isolation | Two projects can use the same run ID. Each read and write resolves the authenticated project, run and engagement, and each evidence reference resolves within its owning scope. |
| Repeated evidence | Two scans of one finding and a scan in a second project can all report the same evidence identity. Reopening the review returns the original evidence row, parent finding, source scan and collection time. A reference with multiple eligible observations requires an exact selection before saving. |
| Changed ownership | A foreign finding, a cursor from another project or a request with another engagement returns an error and discloses no observation. A missing or mismatched saved reference cannot be replaced by another row with the same evidence identity. |
| Historical integrity | An update that removes or rewrites an earlier hypothesis transition fails. A reopening retains the original closure reason and cites at least one proof record new to this question. Reusing an earlier citation alone fails even if the snapshot digest matches. |
| Corrupt storage | The reader revalidates the ledger and checks the stored schema, identity and JSON fields against the canonical document. Altered coverage, extra fields or a mismatched column produce an integrity error. |

The proposed write transaction locks the project/run head, compares the submitted parent revision,
and commits the immutable revision and head update together. A retry compares the full canonical
document for the original parent. Validate submitted JSON bytes with
`ExplorationLedger::from_json_bytes` before PostgreSQL converts them to JSONB and loses
repeated fields. To restore a revision, pass its stored JSONB value and its
separate schema and identity columns to `ExplorationLedger::from_document`. The comparison accepts
PostgreSQL object-key reordering and detects changes to field presence, array order and values.

A disposable PostgreSQL rehearsal exercised restart, competing writers, retry after a later edit,
connection loss, same-run-ID separation between two projects, and four corruption cases. It used
the current ledger codec and a temporary database schema. The production migration, authorization,
reference resolution and application entry points belong to the persistence ticket. For an edit,
pass the locked parent snapshot to `validate_history_since` before committing the new revision.
A second rehearsal rolled back an edited closure reason and a deleted hypothesis, then committed
a reopening and verified both revisions from a new process.

The two-cell team test exercises the existing authenticated evidence reader with three observations
that share one evidence identity. Collection time is outside the evidence digest. The database
makes that digest unique only within one finding and scan. The persistence adapter therefore
needs to retain the selected evidence row ID along with its canonical identity, parent finding
and originating scan. On resume, resolve that row under the authenticated project and engagement
and revalidate the canonical document. The team profile has a provisioned project/engagement
binding. Standalone scan and evidence rows have no engagement column, so the adapter must identify
a trusted source for that association before claiming engagement ownership of historical records.
