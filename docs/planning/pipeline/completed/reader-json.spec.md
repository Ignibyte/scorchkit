---
title: Reserve the fictional reader budget for compact JSON answers
pipeline_id: b10e7b2e-1ced-43d3-babc-e313d4286cc1
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-080
ticket_doc: docs/planning/tickets/closed/TICKET-080-reader-json.md
aar: docs/planning/knowledge/aar/AAR-080-reader-json.md
created: 2026-12-19
---

# Reserve the fictional reader budget for compact JSON answers — spec

## Intent

Make the six optional fictional readings more reliable within the existing token limit. Distinguish a provider-reported cutoff from other invalid replies without keeping rejected text.

## Scope

- Include Update the fixed text request, private offer, response classification, installed terminal integration and reading guides. Keep the same maximum budget, approved data, audience and order.
- Exclude Relaxing response checks, retries, charge increases, real evidence, arbitrary prompts, fallback models, target effects, public release or changed account permissions.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When an operator previews a fictional reading, the terminal shall identify the compact JSON request and the 512-token cap before confirmation. | Exercise the single-role and panel previews in real OMP and confirm stale permission, a zero allowance and no automated network access. |
| REQ-002 | When the confirmed reader requests a response, it shall request one short JSON object with the existing claim fields from the named model under the unchanged limits. | Check support on the selected service using a fictional format example. Verify each role on the new signed package on both private paths separately. |
| REQ-003 | When the provider reports a length cutoff, the reader shall retain validated usage, show the reason without retaining rejected text, and leave other roles unresolved without retry. | Review the result mapping, exercise the saved cutoff accounting and interruption in the public OMP terminal, then confirm the older reading and report remain separate after restart. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Request JSON object mode and reasoning effort none on the already selected model. Ask for a short sentence. Require the same exact structured claims, credential boundary, output checks, source lock and daily allowance as before. | A controlled format-only request returned the requested object and zero reported reasoning tokens. The hosted adapter must still reject invalid, incomplete or refused answers and keep each actual receipt. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-080-reader-json.md`
- AAR: `docs/planning/knowledge/aar/AAR-080-reader-json.md`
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
