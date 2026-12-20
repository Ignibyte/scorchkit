---
title: Read approved fictional review summaries through six attributed voices in OMP
pipeline_id: 210f92f6-f34b-4907-a98b-ed32415f8907
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-077
ticket_doc: docs/planning/tickets/closed/TICKET-077-review-readers.md
aar: docs/planning/knowledge/aar/AAR-077-review-readers.md
created: 2026-12-19
---

# Read approved fictional review summaries through six attributed voices in OMP — spec

## Intent

Let an operator ask about a selected saved record in OMP, preview an optional bounded fictional summary and receive six separately attributed interpretations without changing the formal report.

## Scope

- Include Apple silicon saved-review host, explicitly authorized synthetic summaries, role questions, online and offline progress, consent, account and per-project limits, opinion history, installation guidance and terminal acceptance.
- Exclude Private report transmission, arbitrary chat or commands, tool delegation, production model enrollment, target effects, identifying evidence, credential transfer, inference of consent, replacement of a refused request, optional third-party readers and product release.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a reader is requested, the host shall first show the data, role, provider, model, sharing scope and local budget. Only a matching, fresh confirmation for this version may start requests. | Exercise ordinary chat and the private preview, wrong and stale confirmations, project switches, missing data, changed content and withdrawal. Ensure no unapproved request is made. |
| REQ-002 | When a permitted fictional panel is read, the application shall collect at most one response per requested role and associate each with the selected source, model, skill identity, client time and usage if known. | Exercise one provider contract in a private operator rehearsal on fictional counts. Require the exact signed candidate to repeat all six observations on each installation before qualifying it. |
| REQ-003 | When the application loses a response, reaches a limit, or encounters a decline or an interruption, it shall preserve completed readings and the reason for each gap without resending on restart. | Exercise withheld roles, spending cap, missing access, stop, restart, changed selection and offline recovery. Verify that missing usage and actual costs remain unknown. |
| REQ-004 | When an opinion conflicts with formal claims or evidence is absent, the host shall show the difference without changing the original records or allowing an approval. | Compare source bytes, original reports and explicit disagreement against the public status interface. Check separate project and history displays. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Keep the verified OMP terminal offline. A native adapter can ask one fixed question per approved role at one exact endpoint using the current build’s Keychain item. Only an explicitly confirmed synthetic aggregate is eligible. | The operator can choose the audience from a displayed preview without granting authority to a model. Each request must be recoverable as a separate bounded observation. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-077-review-readers.md`
- AAR: `docs/planning/knowledge/aar/AAR-077-review-readers.md`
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
