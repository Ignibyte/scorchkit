---
aar: AAR-051-foundation-roadmap
ticket: TICKET-051
pipeline: foundation-roadmap
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-051 — Sequence the review foundation before Lotline

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-evidence-coverage-001 | Knowledge register and ticket 050 | Keep tool exits separate from closure. |
| PR-scorchkit-review-fix-independence-001 | Knowledge register | Separate the issuer and verifier from the manager. |

## What happened

The operator chose to build the reusable review foundation before returning to
Lotline. The [backlog](../../FOUNDATION.md) gives six ordered milestones,
two external tool decisions and explicit reasons to reopen deferred work.
The product phase keeps its own scope and independent evidence requirements.

## Novel findings

The saved example reproduced one passed check and one unresolved request in
identical reports. Dropping an item rejected the export. The first milestone
can build on both behaviors and focus on explaining the remaining coverage.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-foundation-trial-001 | Separate the synthetic rehearsal from the product review. | The rehearsal must be possible without access to the product and cannot establish product coverage. |

## Effectiveness

5. The earlier coverage and verification rules provided the acceptance criteria
for both the reusable review and the later product phase.
