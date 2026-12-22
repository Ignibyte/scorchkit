---
aar: AAR-103-blue-reports
ticket: TICKET-103
pipeline: blue-reports
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-103 — Reconcile saved static and runtime analysis reports

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-saved-reconciliation-001 | AAR-069 | Retain original decision counts and unknowns. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge index | External counts cannot establish verified coverage. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge index | One digest with distinct citations, scoped manager reads and separate provenance. |
| PR-scorchkit-managed-occurrence-001 | B04A | No report payload in unprotected inventory or history. |

## What happened

The existing saved reader reproduced five decisions and one reported check in the fixture. The summary reader preserved separate static and deployment labels. A duplicate input had two review citations and one source. Different reports retained their own labels even when an explicit identifier overlapped. Private strings never appeared in the audit, brief or protocol results.

## Novel findings

An early valid run cannot establish attribution for a whole file. Unknown completion, omissions and missing identifiers have different meanings.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-report-attribution-001 | A later conflicting run left the first producer and scope attached to a mixed report. | B09 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-report-attribution-001 | Publish attribution only after all runs agree. Test both producer orders and keep separate counts for unknown completion, omitted and unidentified records. | An early label can misattribute an entire report, even with an unresolved outcome. |

## Effectiveness

5 out of 5. Cross-review tests distinguish partial comparisons and preserve fixture and decision provenance. The independent critics also identified preflight and omission handling improvements.
