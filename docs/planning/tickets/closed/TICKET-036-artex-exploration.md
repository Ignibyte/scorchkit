---
title: TICKET-036-artex-exploration
status: done
ticket_number: 036
type: feature
created: 2026-12-04
closed: 2026-12-15
intake:
pipeline_spec: docs/planning/pipeline/completed/artex-exploration.spec.md
---

# Clean-room ARTEX exploration ledger and porting architecture

## Summary

Document a source-pinned, clean-room analysis of ARTEX and ship the first reusable concept that
ScorchKit does not already own: a provider-neutral exploration ledger. The Rust contract models
goals, hypotheses, inert intents, facts, finding/evidence references, typed graph relationships,
coverage, and a deterministic ready frontier without adding an autonomous executor or granting a
model, prompt, graph edge, or plan any authority.

## Why

ARTEX demonstrates a useful closed-loop planning model, but its AGPL-3.0 implementation cannot be
copied into MIT-licensed ScorchKit and its general offensive execution model is broader than
ScorchKit's application-security and authorization boundaries. ScorchKit already owns safer
equivalents for effects, evidence, jobs, attack paths, triage, model roles, and bounded processes;
the missing seam is an auditable record of what a host intended to investigate, what evidence it
produced, which hypotheses remain open, and which coverage remains unexamined.

## EARS Requirements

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

## Scope

- In: pinned research of `BaaRai/ARTEX` and `failsafe-security/artex`; clean-room concept matrix;
  bounded exploration graph and coverage contracts in `scorchkit-core`; deterministic identity,
  validation, hypothesis lifecycle, and frontier compilation; root-facade exports; focused tests and
  architecture documentation.
- Out: copied or translated AGPL source; autonomous model loops; arbitrary shell, browser, network,
  credential, exploit, or subprocess execution; storage migrations; control/MCP/UI endpoints;
  ARTEX compatibility; asset discovery; traffic interception; target registration; scanner or
  finding mutation; recursive self-improvement; broad network/enterprise/cloud posture.

## Locked decisions

- This is a clean-room implementation. ARTEX source establishes observable concepts only; no
  source text, prompts, database schema, or algorithms are translated into ScorchKit.
- ScorchKit's existing target/finding/evidence/attack-path contracts remain the source of truth;
  the exploration ledger stores typed identities that point at those records.
- Intents are proposals. Capability/effect fields are an execution-time requirement inventory and
  cannot satisfy an engagement policy check.
- The first ticket ships an in-memory canonical domain contract and research map. Persistence,
  scheduler integration, control/MCP projection, and UI visualization require later reviewed
  tickets after this contract is proven.
- Validation uses the normal DIFF gate. No focused-repair or broad-scan exception is authorized.

## Recon

- Public ARTEX source inspected without execution at `BaaRai/ARTEX`
  `490b4e68310ab28babc52a3db6db1a1b4e7117ed` and `failsafe-security/artex`
  `388b1a38c17750215baae8286a6851474b25d116`.
- ARTEX's transferable concepts are its dual graph, goal/hypothesis/intent lineage, explicit
  negative coverage, evidence references, event-driven frontier, and budgeted workers.
- ScorchKit already owns policy-before-effects, bounded execution, durable jobs, traffic/manual
  evidence, attack paths, model provenance, triage, and focused verification. Replacing those
  boundaries would be regression, not a port.
- `PR-scorchkit-policy-before-effects-001`, `PR-scorchkit-proof-evidence-own-provenance-001`,
  `PR-scorchkit-lifecycle-authority-monotonic-001`,
  `PR-scorchkit-public-typed-canonical-redaction-001`, and
  `PR-scorchkit-correlation-work-budget-001` directly constrain the design.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/artex-exploration.spec.md`

## Log

- 2026-12-04: opened.
- 2026-12-04: plan locked from the owner's implementation request after source-only research of
  two public ARTEX continuations and comparison with ScorchKit's completed architecture.
- 2026-12-04: implementation and adversarial inspection completed; the complete workspace
  all-features suite passed with disposable PostgreSQL. Validation remains open because the
  ordinary delivery gate now reports repository-wide RustSec, ShellCheck, and host-tooling drift
  outside this ticket's approved scope; no bypass or suppression was added.

- 2026-12-05: Owner expanded scope to repair release prerequisites first. Include SDK-1
  and SDK-2 from the [MCP compatibility intake](../../intake/INTAKE-mcp-sdk-review.md)
  in validation. These cover the existing saved-evidence prompt builders and their wire
  format. Changing the callable tool catalog is a separate product decision.

- 2026-12-05: Owner confirmed the agent host drives ScorchKit. Preserve MCP as an
  operational interface. The isolated CLI remains available for direct use. The
  prompt-list compatibility change preserves the existing catalog.
- 2026-12-05: During agent-path validation, repaired the no-engagement check for local
  source scans before filesystem access. See the phase 4 validation notes.
- 2026-12-05: Extend revision validation to protect the objective of a declared goal
  before its first hypothesis. The run permission and state-machine work follows in the
  [investigation ticket sequence](../../ROADMAP.md#remaining-investigation-tickets).
- 2026-12-05: Brought the run-purpose record forward as a dependency of the managed
  transport. The existing one-active-ticket pipeline owns this data-contract work. The
  run-permission ticket still owns live enforcement.
- 2026-12-05: Owner approved retiring direct-launch calls on both local stdio and authenticated HTTP, including existing clients. SDK-3 includes denial before dispatch and an end-to-end review of supplied run and ledger records. Managed authorization for new work remains in the next ticket.
- 2026-12-15: Owner approved fixing the existing infrastructure and cloud status
  reporting defect and retaining the three integration regressions. The scope covers
  reporting only. Run the unchanged validation gate.
