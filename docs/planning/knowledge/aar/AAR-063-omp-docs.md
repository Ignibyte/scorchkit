---
aar: AAR-063-omp-docs
ticket: TICKET-063
pipeline: omp-docs
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-063 — Make OMP the documented host for offline review

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-omp-worker-001 | Ticket 062 rehearsal and register | Limit OMP statements to the tested configuration. |
| PR-scorchkit-host-migration-001 | Ticket 061 | Keep the original identity of historical evidence. |

## What happened

The current guides lead with OMP for the synthetic review. The README credits
Codex for development and records the maintainer’s experience of repeated
blocks. Historical results and third-party research retain their original
subjects. Doctor matched all six installed skills.

## Novel findings

The foundation rehearsal and OMP rehearsal use the same role names but
different records. Only the foundation run had a signed passing control.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| Rehearsal labels | A reader could mistake the earlier TENANT pass for the result of the OMP fixture. | README inspection |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-rehearsal-labels-001 | Name the fixture and the observed result together when changing the documented host. | Readers need to distinguish historical proof from current behavior. |

## Effectiveness

The earlier worker and migration records identified which sessions actually
ran and which historical results belonged to other inputs. Public checks
confirmed the new entry point and all 21 pre-archive checks passed.
