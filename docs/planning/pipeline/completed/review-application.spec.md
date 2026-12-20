---
title: Open a saved ScorchKit review from a project in ordinary OMP
pipeline_id: 25af3416-30ff-4007-8bf1-80f13d27be11
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-073
ticket_doc: docs/planning/tickets/closed/TICKET-073-review-application.md
aar: docs/planning/knowledge/aar/AAR-073-review-application.md
created: 2026-12-19
---

# Open a saved ScorchKit review from a project in ordinary OMP — spec

## Intent

Open an enrolled project in OMP and answer plain questions about the selected saved record using an independently executable ScorchKit reader.

## Scope

- Include The first two delivery steps. Prove project recognition, local question answering, source display, external saved input and restart using the packaged reader and a trusted OMP UI on Apple silicon.
- Exclude Live panel qualification, provider keys, public distribution, network access, scanner execution, general tools, autonomous control of another host and product sign-off.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the user launches OMP at an enrolled location, the application shall identify its selected review and distinguish unrelated locations. | Exercise a real interactive OMP session at two locations and a missing location. |
| REQ-002 | When a user asks ordinary review questions, answers shall distinguish zero cases, two cases, new evidence and an unavailable record. | Compare output with the independent Rust command through PTY and CLI. |
| REQ-003 | When a user selects another record, the application shall keep a project-specific selection and preserve original bytes. | Reopen after a change and check the source and selected label. |
| REQ-004 | When a local input, tool, role or saved state is untrusted or invalid, the application shall withhold the affected result. | Reject invalid requests, bad paths, modified assets, wrong pins and unknown commands without revealing inputs. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Ship a separate review-only executable using the same Rust projection. Bind each project outside the checkout. Keep the offline rehearsal intact. | Directory contents cannot choose a reader, private project or executable. The first milestone must work with no model or file pasted in chat. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-073-review-application.md`
- AAR: `docs/planning/knowledge/aar/AAR-073-review-application.md`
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
