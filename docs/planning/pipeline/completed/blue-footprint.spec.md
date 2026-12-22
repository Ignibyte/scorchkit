---
title: Bind each review to a project, release and deployment
pipeline_id: 007e5507-455a-4923-ac85-90a77daa32da
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-094
ticket_doc: docs/planning/tickets/closed/TICKET-094-blue-footprint.md
aar: docs/planning/knowledge/aar/AAR-094-blue-footprint.md
created: 2026-12-21
---

# Bind each review to a project, release and deployment — spec

## Intent

Start with a project the operator already owns. Preserve what connects its components, source, build and deployment, including links the operator cannot yet prove. Reopen that picture after a restart and show exactly which inputs changed.

## Scope

- Include a bounded, versioned local declaration, typed relationships, evidence references, history, change preview and a private readback in the existing project kit.
- Exclude automatic discovery, remote access, assessment launches, model dispatch, new tools, publication and changes to the operator's installed projects. The footprint describes ownership and provenance. It cannot authorize an action.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator supplies a project declaration, ScorchKit shall show its components, source revision, build identity, deployment, environment and policy version under the existing project ID. | Apply a fictional two-component declaration and compare terminal and JSON output with the expected relationships. |
| REQ-002 | When a connection is only asserted or absent, ScorchKit shall mark its evidence state explicitly. | Omit the build record and compare unknown, declared and corroborated links without inferring provenance from matching names. |
| REQ-003 | When a deployment changes, ScorchKit shall retain the previous snapshot under its original identity. | Reopen two snapshots with the same build and different deployment IDs after a service restart. |
| REQ-004 | When an update has a stale parent, ScorchKit shall reject it without replacing newer work. | Race two clients against one revision, retry the accepted request and check exactly one successor. |
| REQ-005 | When a declaration is invalid or outside its project, ScorchKit shall reject it before persisting any partial state. | Exercise duplicate keys, ambiguous IDs, unsafe input, over-limit data, dangling edges, a wrong volume and a second project with an identical artifact digest. |
| REQ-006 | When an existing 1.2 project has no declaration, ScorchKit shall retain its inventory history with footprint status unknown. | Compare history and citations before and after opt-in upgrade, backup, restore and rollback on a disposable copy. |
| REQ-007 | When the operator previews a declaration, ScorchKit shall describe the proposed change without modifying the accepted snapshot. | Compare state digests before and after preview, then require the exact approved input and parent on apply. |
| REQ-008 | When a footprint operation is denied or accepted, ScorchKit shall emit an audit event free of private paths and raw document values. | Test success, denial, interruption, expiry and redaction canaries through the public client. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Preserve the existing project ID and observation history. | The owner wants agent choice inside one application project. |
| 2 | Keep deployment, build, source and environment identities distinct. | A build can be deployed more than once. |
| 3 | Maintain evidence authority outside chat and declarations. | A label, matching digest or agreement between readers cannot authenticate the producer. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-094-blue-footprint.md`
- AAR: `docs/planning/knowledge/aar/AAR-094-blue-footprint.md`
- [Roadmap and worked example](../../intake/INTAKE-blue-team-review.md)
- [Project service](../../../../integrations/project/runtime/src/main.rs) and [task binding](../../../../crates/scorchkit-core/src/exploration/run.rs)

## Confirmed public behavior

Open a disposable 1.2 project. Preview the owner-supplied release declaration against its last accepted parent. Apply that exact revision explicitly. Read the project again after restart and compare the current release with a named previous snapshot. Removing a link leaves the old snapshot accessible. Declared, unresolved, corroborated and conflicting relationships stay distinguishable. Corroboration requires matching trusted records and scope. The first version may leave links unverified until such evidence exists.

Confirmed touching points are the core domain, project service and migration, host client, project template and public acceptance suite. Reuse project storage. Review schema bounds, revision checks, backup compatibility, storage ownership and recovery before implementation. Limit effects to operator-selected local input, audited project-local state and the existing authorized project transport. Preserve the offline checker, legacy inventory observations and kit version 1.2.0. The design notes record the confirmed manifest and rollback rehearsal.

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
