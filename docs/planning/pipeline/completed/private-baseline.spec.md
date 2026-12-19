---
title: Pin a private saved review to its own product and revision
pipeline_id: 28d4259e-a778-4407-904d-305dcfb0bd4d
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-068
ticket_doc: docs/planning/tickets/closed/TICKET-068-private-baseline.md
aar: docs/planning/knowledge/aar/AAR-068-private-baseline.md
created: 2026-12-19
---

# Pin a private saved review to its own product and revision — spec

## Intent

Confirm which retained project, policy and revision a private review represents. Keep all application records outside this checkout.

## Scope

- Include a private review scope record, checks of retained evidence identity and a public operator guide illustrated with the bundled examples.
- Exclude product data or current identifiers in Git, live provider calls, changes to source or project databases, new approvals and any assessment activity.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator establishes a baseline, the private record shall distinguish the implementation and bind the original identity, revision, scope and policy. | Compare the retained record, verified input inventory and CLI result. |
| REQ-002 | When a different revision or policy is supplied, the rehearsal shall leave the accepted inputs unchanged. | Replay the original under its retained plan before and after a negative check on a separate copy. |
| REQ-003 | When the guide illustrates this workflow, it shall use only synthetic examples. | Resolve the local links and reproduce the documented checks with the public fixtures. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Bind one retained context to the original projection and review IDs. | A digest checks consistency. Trust in its issuer requires a separate check. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-068-private-baseline.md`
- AAR: `docs/planning/knowledge/aar/AAR-068-private-baseline.md`
- Architecture: docs/architecture/review-evidence.md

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
