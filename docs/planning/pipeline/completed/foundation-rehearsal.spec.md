---
title: Prove the complete synthetic review and independent repair replay before product use
pipeline_id: 5538e015-a42a-4d60-9750-790b9d32e231
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-059
ticket_doc: docs/planning/tickets/closed/TICKET-059-foundation-rehearsal.md
aar: docs/planning/knowledge/aar/AAR-059-foundation-rehearsal.md
created: 2026-12-17
---

# Prove the complete synthetic review and independent repair replay before product use — spec

## Intent

Rehearse the entire synthetic review through the public CLI, real separate reviewer sessions, the trusted Stop hook and an independent replay host. Keep the evidence and a repeatable public regression. The gate before product use requires combined proof. A completed panel, a clean exit and a signed pass on one part can all coexist with missing control evidence or an unreviewed finding.

## Scope

- Execute milestone 6 only. Keep a reusable integration scenario, the release evidence matrix and the results in the operator documentation. Use synthetic records and an isolated ephemeral signing identity.
- No product data, third-party scans, release approval, model dispatch in core, persistent issuer secrets, public publication or changes to trusted hook configuration.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When beginning the rehearsal, the maintainer shall reconcile deliveries 052–058, the ten design improvements, three primary references, both tool decisions and baseline operation without optional software. | Check delivery receipts, confirm measured files on a clean second host and pin a synthetic revision and complete nonempty input. Keep the product on hold pending full delivery. |
| REQ-002 | When the synthetic panel is reviewed, the host shall obtain four skill-bound responses and a separate closing opinion and reproduce a trusted terminal decision. | Use distinct approved Blue sessions with sanitized fixtures. Verify input and skill identities, partial progress, the real Stop event, repeated restart and independent replay. Keep formal and advisory decisions separate. |
| REQ-003 | When a dated repair is checked, a separate synthetic issuer shall sign scoped retest results without rewriting the saved review. | Verify the two-part repair, replay a confirmed decision and preserve the earlier history after a later contradictory record reopens the affected case. |
| REQ-004 | When a page is missing, an assignment is stale, an observation repeats, a signature is untrusted or closing is interrupted, the reader shall reject or preserve the appropriate gap. | Inspect CLI status, error or unresolved count for every negative. Recheck original bytes and record an independent review of the result. |
| REQ-005 | When the rehearsal concludes, retain a redacted summary, test identities, revision, results and matching worktree receipt. | Validate the public walkthrough and cross-host report, run both full gates without skips, pair the archived receipt with the tested snapshot and allow only the bounded product evidence phase. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Separate the specialist work, host session metadata, signed retest and independently verified receipt. Never synthesize votes, hosted callbacks or independent product records. | Check all six exit items against evidence. A conflicting retest reopens its part. One remaining gap prevents a clean decision. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-059-foundation-rehearsal.md`
- AAR: `docs/planning/knowledge/aar/AAR-059-foundation-rehearsal.md`
- Use existing review-findings, review-host, review-controls and trusted callback contracts. The host supplies pseudonymous authors, independent synthetic issuer and saved inputs. Keep only a redacted summary and a provider-independent regression under version control. Do not add a runtime provider dependency or a scanner.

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
