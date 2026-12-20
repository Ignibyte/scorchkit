---
aar: AAR-073-review-application
ticket: TICKET-073
pipeline: review-application
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-073 — Open a saved ScorchKit review from a project in ordinary OMP

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-acceptance-001 | Ticket 072 | Compare the original records to the observed output independently. |
| PR-scorchkit-status-windows-001 | Ticket 071 | Check the actual interactive client and source records after restart. |
| PR-scorchkit-review-status-001 | Ticket 070 | Carry the exact private record identity separately from its display. |
| PR-scorchkit-omp-worker-001 | Ticket 062 | Use a fresh isolated context and pinned installation instead of assuming a runnable installed panel. |

## What happened

Built a narrow reader with measured role files and a native project host. The installed terminal reads a fresh projection for ordinary questions. Compared the narrow and full CLI on three fictional exports and added unavailable, missing-export and altered-state cases.

## Novel findings

The terminal limits widget height. Paging the source and checking the actual terminal over two restarts found issues that component-level approval tests did not exercise.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Changing the selection between launches could report the same source. A source question with an unknown label could display the selected review. | Independent static inspection followed by interactive checks |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-application-001 | Exercise explicit source questions and cross-session switches through the installed host. Compare the previous selection and its trust inputs with the new selection. | A lookup by the new label can find an old copy while hiding the switch from the previously displayed record. |

## Effectiveness

The installed terminal showed the exact expected counts for four record states. Added checks for both an unchanged and a different selection across restarts. Public questions and sources passed with a restricted terminal and independent CLI agreement.
