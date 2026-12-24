---
title: Prove session flows on existing tools and ungate rung 3
pipeline_id: fce19bd4-b2e4-46a6-b690-952c4e8c73d4
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-124
ticket_doc: docs/planning/tickets/closed/TICKET-124-session-capability-proof.md
aar: docs/planning/knowledge/aar/AAR-124-session-capability-proof.md
created: 2026-12-23
---

# Prove session flows on existing tools and ungate rung 3 — spec

## Intent

TICKET-124 was scoped to grow the red tool catalogue with a "stateful web/session" tool. Reading the
worker (`integrations/defense/src/web.rs`) shows the single-shot `web_request` already supports
session flows: `reserved()` blocks only framing headers, not `Cookie`/`Authorization`, and the
response returns Set-Cookie. A cookie-jar/redirect tool would bundle sub-requests behind one ledger
entry - more capability, less accountability, which ground rule 4 says to flag, not build. So this
ticket proves the capability already exists (one live multi-step run), locks it with an offline
guard, documents it, and ungates ladder rung 3 - adding no new tool. (Reframe confirmed by the
operator, 2026-12-23; supersedes intake `INTAKE-red-tool-catalogue-growth`.)

## Scope

- In:
  - A live, confined, multi-step engagement run proving the operator carries session state across
    separate ledger entries (authenticate -> reuse the token in a later request) on the current tools.
  - An offline guard asserting `web.rs` keeps framing headers reserved while leaving
    `Cookie`/`Authorization` available, so the session capability cannot silently regress.
  - A knowledge note recording the ground-rule-4 decision.
  - Ungating ladder rung 3 (no tool dependency remains; the objective is first-run in TICKET-125).
  - A persona line making the session method (carry the token in a header across requests) explicit.
- Out: any new executor or capability; a cookie-jar/redirect tool; changing `web.rs` behavior;
  climbing rung 3 for real (TICKET-125).

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the operator authenticates and then reuses the credential in a later request, ScorchKit shall record each request as its own ledger entry under the confined surface. | Live multi-step run; scorecard PASS + >= 2 allowed web_request ledger entries, confinement intact. |
| REQ-002 | `web.rs` shall keep Host/Content-Length/Connection/Transfer-Encoding reserved and shall not reserve Cookie or Authorization. | Offline guard test over `web.rs`. |
| REQ-003 | When rung 3 is validated, it shall carry no `requires_ticket` and use only engine-executable capabilities. | Ladder validator (ungated rung path). |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Add no new offensive tool; prove the existing capability and ungate instead. | Ground rule 4: a stateful tool bundles sub-requests behind one ledger entry - capability without proportional accountability. |
| 2 | Keep the single-shot web_request as the session primitive; the operator carries state in a header. | One request = one ledger entry is the more accountable design. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-124-session-capability-proof.md`
- AAR: `docs/planning/knowledge/aar/AAR-124-session-capability-proof.md`
- Architecture: no code behavior change; a live proof run + an offline guard over `web.rs` + a ladder edit + a persona line + a knowledge note.
- Supersedes: `docs/planning/intake/INTAKE-red-tool-catalogue-growth.md` (reframed per ground rule 4).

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
