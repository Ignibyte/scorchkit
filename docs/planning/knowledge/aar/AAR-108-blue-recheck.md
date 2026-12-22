---
aar: AAR-108-blue-recheck
ticket: TICKET-108
pipeline: blue-recheck
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-108 — Verify corrections and reopen affected decisions

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-foundation-replay-001 | Knowledge index | Verify both prior and reopened states. |
| PR-scorchkit-signed-repair-scope-001 | Knowledge index | Pin the complete set of parts and signed scope. |
| PR-scorchkit-reopen-new-citation-001 | Knowledge index | Require new external evidence on the current chain. |
| PR-scorchkit-control-projection-001 | B12 | Project only the applicable case and its dependencies. |

## What happened

The project uses the existing signed repair evaluator and stores successive commitments for each case. Reopening preserved the original closure and client outcome. A later pass kept the failed server evidence. The installed CLI showed changes for signed release, deployment, build and inventory separately. Missing links remained unknown.

## Novel findings

Signed histories may retain a failure across a later pass. The last observation and the rating it supports can differ.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-governing-retest-001 | A later pass obscured the governing failure reference on a reopened repair. | B14 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-governing-retest-001 | Keep a reference to the observation that governs each part independently from the most recent submission. | The underlying decision can be sticky. Managers need the governing receipt and the next decision reference after a restart. |

## Effectiveness

5 out of 5. The independent passes caught omitted dependencies and a distinction between governing and latest evidence. Installed rehearsals compared the two references after a change.
