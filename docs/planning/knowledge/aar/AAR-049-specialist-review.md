---
aar: AAR-049-specialist-review
ticket: TICKET-049
pipeline: specialist-review
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-049 — Coordinate specialist reviews of saved control evidence

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-coordinated-review-001 | Register and ticket 048 | Preserve adverse priorities and stop pins. |
| PR-scorchkit-review-specialist-notes-001 | Register and ticket 044 | Keep opinions separate and group disagreements. |
| PR-scorchkit-review-coverage-report-001 | Register | Reject superseded assignments. |

## What happened

Added the optional review panel, six skills, role-specific guidance, five integration scenarios and linked HTML. A private host trial used four distinct sessions and a separate closing reviewer. The manager retained the tool's decision and verified a real Stop through replay.

## Novel findings

A closing reviewer proposed a different priority from the recorded workflow. Removed priority selection from the skill. The skill pin rejected the older closing response while all four unrelated assignment IDs stayed valid.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-specialist-round-001 | Reserve space for every reply before issuing an immutable roster. | Editing earlier notes to make room would invalidate all assignments. |

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

5. Earlier work supplied the opinion ledger, signature boundary and stop logic. The round reuses them without building another proof system.
