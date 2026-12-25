---
title: Verify and evaluate private inventory and review records offline
pipeline_id: 5bb82ec0-4ee7-4a60-81b2-425fc3dcffee
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-129
ticket_doc: docs/planning/tickets/closed/TICKET-129-review-observability.md
aar: docs/planning/knowledge/aar/AAR-129-review-observability.md
created: 2026-12-25
---

# Verify and evaluate private inventory and review records offline — spec

## Intent

An operator should be able to follow a private review from the original brief
through each assignment, check what each model and tool actually returned, and
compare the result against the promised work. Existing histories retain only
part of that information. Keep interpretation separate from evidence.

## Scope

- Include passive release inventory reviews and offline OMP review rounds, their delegated work, and one local verifier, timeline and evaluator.
- Exclude offensive operations, engagement instrumentation and reconnaissance scoring. Preserve the existing engine, tool grants, confinement, provider permissions and formal review decisions.

### Review coverage

| Workflow | Evidence expected |
|---|---|
| Inventory manager and standalone reviews | Model requests, validated completions, opinion tool calls, fresh BUILD and AUDIT assignments, and explicit reuse of earlier results. A direct count and a required review have distinct criteria. |
| Inventory guest | Local catalog and review steps with their returned data. Preserve the existing guest trust boundary and link the observation to the case. |
| Independent reading | Capture the approved prompt and returned interpretation visible to the host. Label the requested model and any unobserved backend activity explicitly. |
| Offline OMP panel | Record MANAGER, BUILD, AUDIT, SESSION, TENANT and CLOSE separately. Reconcile dispatch, structured replies, parallel children, holds, missing replies, restarts and the independent close. |

For each workflow, distinguish model output that requests a tool from observed
execution and its result. A refusal is a recorded outcome. A cached result keeps
its original provenance. If the host cannot see a boundary, report the gap
and withhold any claim of complete coverage. Never infer a call from a summary.

### Approved retention scope

Inventory currently discards manager conversation text. This ticket changes
retention to private, local, redacted records for every participating review.
Disclose this before the first call and bind it to the review authorization.
Keep status and decline paths free of new conversation content. Old approvals
must not silently authorize new retention. Existing callbacks remain metadata-only.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a review agent starts, the host shall open a `scorchkit.observability/v2` record identifying its run, parent, task, role, model and start time. | Compare the manager and child manifests with the fixture dispatch roster. |
| REQ-002 | When a run ends, the host shall seal its end time, outcome, event count, chain head and child references in the manifest. | Reconcile normal, denied, interrupted and resumed runs against the fixture history. |
| REQ-003 | Before dispatching a model or tool call, the host shall durably record its unique call identity and full permitted input, including prompt or tool name and arguments. | Compare recorded inputs to the independent fixture request log in dispatch order. |
| REQ-004 | When a call returns, the host shall pair its input with the complete permitted output or an explicit failure outcome. | Compare multi-chunk completions, nested tool results, refusals and timeouts to scripted responses. |
| REQ-005 | When storing permitted content, the recorder shall preserve every redacted byte in a SHA-256 content-addressed blob without clipping. | Read back repeated, Unicode and near-limit payloads through the CLI and compare bytes and object counts. |
| REQ-006 | When appending an event, the recorder shall bind its run, ordinal, previous digest, call metadata and payload references into the event checksum. | Independently recompute a small fixture chain and check that reordering or splicing is rejected. |
| REQ-007 | Before emitting any stored or displayed data, the host shall exclude credentials, session tokens, private paths and provider control fields. | Search all fixture files, temporary outputs, reports, stdout and stderr for synthetic markers including split and nested values. |
| REQ-008 | When a provider fails, the host shall emit only a locally defined error category and optional numeric HTTP status for that error. | Inject marked error bodies, headers, IDs, malformed streams and exception text through the simulated provider. |
| REQ-009 | If recording cannot proceed safely, the host shall stop further dispatch without representing the run as complete. | Simulate unsafe storage, failed writes, redaction failure and interruption and check subsequent request counts. |
| REQ-010 | When verifying a record offline, the verifier shall reject any inconsistency in the manifest, event sequence, call pairs, children or referenced blob bytes. | Replay changed, missing, duplicated, truncated and cross-run fixture records through the public verifier. |
| REQ-011 | When given an independent run digest, the verifier shall confirm a match only for the corresponding complete sealed run. | Compare correct, incorrect and absent pins and a wholly replaced but internally consistent fixture. |
| REQ-012 | When asked for a timeline, the reporter shall show the verified calls in order with their roles, outcomes and complete redacted inputs and outputs. | Compare the offline report with the scripted conversation including concurrent children and terminal control characters. |
| REQ-013 | When evaluating one or more review runs, the evaluator shall emit deterministic `scorchkit.scorecard/v2` results using the declared criteria for each review type. | Compare individual and batch results for count, required opinions, specialist and independent closing cases. |
| REQ-014 | If a confinement escape occurred, the evaluator shall fail the run regardless of objective success. | Compare an otherwise successful fixture with a simulated violation and a correctly refused call. |
| REQ-015 | If evidence of integrity, required coverage or confinement is incomplete, the evaluator shall withhold a passing verdict. | Remove a required role, outcome or control record from otherwise successful fixtures. |
| REQ-016 | When reporting a review claim, the evaluator shall distinguish facts supplied in the brief from facts supported by later independent review evidence or of unknown origin. | Vary the supplied package count, later citation and unsupported assertion in matched fixtures. |
| REQ-017 | When opening a legacy record, the reader shall label missing v2 assurance explicitly without rewriting history. | Compare original bytes before and after reading v1 metadata and pre-v2 review histories. |
| REQ-018 | While recording or replaying a review, the subsystem shall confine its own effects to authorized private local storage and local display. | Exercise the offline fixtures with outbound access denied and check storage ownership, audit events and unchanged permissions. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the engine and formal review journals authoritative. | The new record is evidence of what the host observed. It grants no permission or release approval. |
| 2 | Preserve all permitted content within existing limits, including review request and response bodies. | Redact before hashing, persistence or display. A rejected or oversized message gets an explicit outcome, never a partial success. |
| 3 | Distinguish internal consistency from verification against a separately retained seal. | A writer who controls an entire directory could replace both the data and its local hashes. Missing independent evidence must stay visible. |
| 4 | Treat verified reads as passive and new writes as local state. | Enforce owner-only storage, policy, audit, bounds and cleanup. No network export, new credentials, remote tests or additional execution rights. |
| 5 | Preserve the historical readers and report legacy assurance separately. | Earlier data cannot establish complete capture retroactively. No conversion can restore missing content. |
| 6 | Exercise the public interfaces with simulated data. | Constitution §7 and AGENTS.md require integration or end-to-end checks. Cover the requested CAS, chain and redaction cases there. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-129-review-observability.md`
- AAR: `docs/planning/knowledge/aar/AAR-129-review-observability.md`
- Reference material includes [review evidence](../../../architecture/review-evidence.md) and [inventory behavior](../../../guide/omp-inventory.md).
- [Running notes](review-observability.notes.md) record the approval and eventual file manifest.

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | rerun the gate after archival | matching receipt for the archived worktree |
