---
title: Clean-room ARTEX exploration ledger and porting architecture
pipeline_id: 56f1bb2d-cc85-42c6-940c-ea83d8e91068
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-036
ticket_doc: docs/planning/tickets/closed/TICKET-036-artex-exploration.md
aar: docs/planning/knowledge/aar/AAR-036-artex-exploration.md
created: 2026-12-04
---

# Clean-room ARTEX exploration ledger and porting architecture — spec

**Owner amendment, 2026-12-05.** Validate the public contracts with integration and end-to-end checks through `just validate`. The owner retired unit and mutation tests. The stopped run issued no receipt.


## Intent

Create a durable clean-room analysis of ARTEX and implement a bounded, provider-neutral Rust
exploration ledger that lets ScorchKit and its hosts record investigative reasoning without
granting that reasoning execution or evidence authority. The ledger complements the existing
application workflow, attack-path, model-analysis, job, and triage contracts rather than replacing
them.

## Scope

- In: source-pinned concept analysis; typed exploration nodes and edges; append-preserved
  hypothesis transitions; inert capability/effect requirements; typed evidence/finding/target
  references; exact coverage and gaps; deterministic frontier compilation; canonical identity;
  root exports, tests, and architecture docs.
- Out: AGPL code translation; autonomous execution; model invocation; network/filesystem/process
  effects; credentials or payloads; persistence, MCP/control/UI projection; asset inventory;
  finding or attack-path transitions; recursive self-improvement.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator reviews the ARTEX porting analysis, ScorchKit shall provide a source-pinned clean-room architecture map that distinguishes reusable concepts, existing ScorchKit equivalents, deferred work, rejected unsafe behavior, and AGPL provenance. | Documentation review against the pinned repository commits and referenced ScorchKit architecture. |
| REQ-002 | When a host compiles an exploration snapshot, ScorchKit shall return one versioned, stably identified provider-neutral ledger containing bounded goals, hypotheses, inert intents, facts, finding references, hints, typed relationships, coverage, and frontier state. | Core construction, serialization, stable-identity, ordering, and public re-export tests. |
| REQ-003 | When exploration input is malformed, oversized, secret-bearing, cyclic in intent dependencies, duplicated, or refers to an invalid node or relationship, ScorchKit shall fail with a typed validation error before publishing a ledger. | Boundary tables, malformed graph, dependency-cycle, redaction, duplicate, and limit tests. |
| REQ-004 | When a hypothesis closes or reopens, ScorchKit shall require an append-preserved valid transition with a nonempty reason and exact evidence references, and shall keep a closed hypothesis out of the ready frontier until an evidence-backed reopen transition exists. | Hypothesis state-machine and frontier negative/positive tests. |
| REQ-005 | When an intent is assessed for the frontier, ScorchKit shall select it only while its goal and hypothesis are open, its declared dependencies succeeded, the run is active, and the bounded stable priority order admits it; the result shall retain the intent's exact capability and strongest-effect requirements without treating them as grants. | Complete frontier truth table, deterministic ordering, cap, and no-authorization tests. |
| REQ-006 | When coverage is compiled, ScorchKit shall distinguish reported proof, evidence-backed negative results, reasoned non-applicability, and follow-up work; it shall report missing entries/evidence/reasons and shall never infer clean coverage from the absence of a finding. | Coverage outcome/gap/completeness tables and absence-does-not-mean-clean tests. |
| REQ-007 | When facts, findings, hints, or model/host conclusions enter the graph, ScorchKit shall preserve them as typed references or labeled context and shall not create scanner evidence, transition finding/attack-path state, register a target, or authorize an effect. | Reference-kind, hint-provenance, evidence-separation, and source inspection tests. |
| REQ-008 | When another host consumes the exploration contract, no field or behavior shall require ARTEX, Codex, Claude, ChatGPT, or another agent vendor. | Provider-neutrality source scan and JSON contract tests. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Reimplement concepts from observable behavior; copy no ARTEX source, prompts, schemas, or text. | ARTEX is AGPL-3.0 and ScorchKit is MIT; clean-room separation preserves licensing and design independence. |
| 2 | Reuse ScorchKit target, finding, evidence, attack-path, policy, job, and model boundaries by typed identity. | Those completed contracts are stronger than ARTEX's equivalents and remain authoritative. |
| 3 | Compile immutable canonical snapshots rather than add an autonomous loop. | A pure contract is testable, provider-neutral, and incapable of bypassing engagement policy. |
| 4 | Store append-preserved hypothesis transitions and derive the current state. | Closing or reopening a direction must retain the evidence and reason that justified it. |
| 5 | Treat capability and effect labels as requirements only. | A plan or model proposal cannot mint a grant; execution must later reauthorize through the ordinary engine. |
| 6 | Treat explicit coverage entries, not absent findings, as coverage evidence. | Negative assurance requires observable work and evidence. |
| 7 | Reject over-limit or noncanonical input rather than truncate or silently drop it. | Hidden nodes, edges, gaps, or frontier items would corrupt planning and audit meaning. |
| 8 | Defer persistence and public tool surfaces until the domain contract is validated. | Avoids coupling storage/MCP/UI to an unproven graph shape and keeps this ticket independently shippable. |
| 9 | Use the normal DIFF gate. | This feature has no owner-approved focused-repair exception. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-036-artex-exploration.md`
- AAR: `docs/planning/knowledge/aar/AAR-036-artex-exploration.md`
- Architecture:
  `docs/architecture/exploration-ledger.md`
- Research:
  `docs/architecture/artex-clean-room-port.md`

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |

## Release prerequisite added during validation

The owner authorized expanding blocked work on December 5. Move the three existing
saved-evidence prompt builders from the root transport to the MCP package, use the
locked SDK's role type, and test their serialized replies. A missing finding alone
cannot establish remediation. See [the acceptance cases](../../intake/INTAKE-mcp-sdk-review.md).
The ordinary DIFF receipt is still required.

## Goal history acceptance

The owner requested implementation of purpose-bound runs. For 036, once a goal is
recorded, a later revision shall preserve its ID, node kind, and objective even when it has
no hypothesis yet. A goal may gain proof and a follow-up may add a goal. Reuse the existing
revision-history check for both editing and comparing independently restored snapshots.
Keep the v1 wire representation and digest. The [remaining ticket sequence](../../ROADMAP.md#remaining-investigation-tickets)
covers binding a primary goal to a run and enforcing permissions.

The purpose-bound workflow also replaces the web-assessment and finding-investigation
templates' execution instructions with objective intake and evidence review. Keep the
five catalog names and their required arguments. The SDK must return a completed prompt
with caller input confined to the user message for these two templates. Prompt delivery
does not establish runtime confinement.

## Run-purpose binding before transport migration

The shared tool transport has no run-specific authority boundary. Bring forward the
data contract from the queued run-purpose ticket so the managed interface can reference
a verified task. Add a separate versioned run document naming the engagement, target,
primary goal, completion criteria, purpose, source revision where applicable, and specific
v1 ledger snapshot. Compare an independently stored digest and resolve the exact goal on
restore. Advance only from the referenced parent after verifying ledger history. Existing
v1 snapshots retain their wire format. Live authorization, host resolution of target and
revision, named storage and transport dispatch remain separate acceptance cases.

## Owner-approved result reporting repair, 2026-12-15

Use the existing typed outcome contract for infrastructure and cloud modules.
The repair changes reporting only. It preserves selected modules, authorization,
event ordering, findings, and the legacy skipped-module list.

| ID | Requirement | Verification |
|---|---|---|
| REPORT-1 | When a selected module completes, the runner shall retain its finding count in a successful outcome. | Inert inventory modules and the completed subset in `external_tool_contract`. |
| REPORT-2 | When an applicable module lacks a required tool and no module failed, the runner shall report incomplete execution. | Both runners with an unavailable prerequisite and one completed module. |
| REPORT-3 | When a module fails, the runner shall report degraded execution even if a different module was skipped. | Compare emitted events, retained findings and reopened JSON for each runner. |
| REPORT-4 | When an error contains a credential assignment, reporting shall redact the value. | Compare the error event and serialized report with a synthetic marker. |
