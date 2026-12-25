---
aar: AAR-128-inventory-reply-integrity
ticket: TICKET-128
pipeline: inventory-reply-integrity
status: submitted
opened: 2026-12-24
submitted: 2026-12-24
effectiveness: 4
---

# AAR-128 — Validate Blackfrost inventory replies and preserve reader history

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-inventory-session-001 | AAR-087 and the knowledge register | Verify the terminal response, specialist record and fresh status separately. |
| PR-scorchkit-reader-json-001 | AAR-080 and earlier reader notes | Keep explicit length cutoffs and token counts separate. |
| PR-scorchkit-review-readers-001 | AAR-077 | Retain attempts and withdrawal history across versions. |

## What happened

A simulated AUDIT stream reported length on choice zero and stop on a second choice. The client originally marked the reading returned and reused it after restart. A separate historical fixture showed a valid older model ID could disable the entire live journal. The changes keep per-request completion checks separate from historical attribution.

## Novel findings

A manager tool turn is intermediate. A usage-only trailer is metadata. Neither can complete a cut-off answer. Replaying through OMP, then reopening the same case, distinguishes a rejected attempt from a cached success.

An ordinary manager reply also succeeded with no assigned opinions, with only BUILD and after an AUDIT outage. In a separate synthetic rehearsal four opinions left the formal close pending while the host had spent every attempt. Both problems required checking what the host could actually accept or launch.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-inventory-completion-001 | A finish on another choice hid a cutoff. | Offline inventory AUDIT replay. |
| BF-scorchkit-inventory-coverage-001 | A manager claimed completion despite an unanswered role. | Native OMP replay with simulated BUILD and AUDIT. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-inventory-completion-001 | Verify one choice, consistent IDs and one finish before retaining a reply. | Later chunks cannot repair another answer. |
| PR-scorchkit-reader-attribution-001 | Keep recognized historical IDs separate from the exact live model. | A rotated model cannot erase historical usage or change pricing attribution. |
| PR-scorchkit-inventory-coverage-001 | Reconcile saved assignments by case, role and selected model before accepting a release answer. | A terminal answer can arrive without a completed review. |
| PR-scorchkit-closing-budget-001 | Check the remaining launch allowance separately from formal close eligibility. | Four returned opinions can consume the last attempt. |

## Effectiveness

The earlier guidance led to a repeatable check across separate OMP invocations. Recovery and history checks passed locally. The full delivery gate and AAR submission remain open.
