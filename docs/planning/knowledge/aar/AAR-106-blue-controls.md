---
aar: AAR-106-blue-controls
ticket: TICKET-106
pipeline: blue-controls
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-106 — Evaluate saved tenant, session and audit test results

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-control-evidence-001 | Knowledge index | Use the exact control reader and complete case set. |
| PR-scorchkit-producer-withdrawal-001 | Knowledge index | Retain the original decision and refuse reliance after withdrawal. |
| PR-scorchkit-configuration-selection-001 | B10 | Apply the offline reader limit to selection and reread. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge index | Bind formal release, project, control and role independently. |

## What happened

The managed project reproduced three verified passes and a SESSION failure. Every omitted case stayed open. A changed release, withdrawn key or producer kept the original assessment historical. The installed reader distinguished explicit policy exclusions from measurements. No test connected to a real account.

## Novel findings

A summary can be wrong even when the evaluator got the decision right. The set of checks used to calculate case totals, dependencies and inventory identity must match the scope of the original decision.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-control-projection-001 | A rejected claim for an unrelated release could influence current case counts or hide the accepted inventory digest. | B12 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-control-projection-001 | Project only the shared evaluator’s applicable claims into current counts and bindings. Report rejection reasons separately. Verify a matching claim alongside a rejected claim and separately exercise absent release links. | A rejected claim must neither weaken nor strengthen the evidence bound to the current release. |

## Effectiveness

5 out of 5. Independent inspection identified missing membership, mixed attribution, the need for withdrawal references and an all-excluded closure gap.
