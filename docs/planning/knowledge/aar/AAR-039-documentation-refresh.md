---
aar: AAR-039-documentation-refresh
ticket: TICKET-039
pipeline: documentation-refresh
status: submitted
opened: 2026-12-16
submitted: 2026-12-16
effectiveness: 4
---

# AAR-039 — Reconcile the roadmap, delivery guidance and host access documentation

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| AAR-038 and isolated inventory notes | Closed ticket review | Yes, separates one reference host from future deployments. |
| Constitution §§0, 3, 7 | Compared earlier release instructions | Yes, historical gate requirements have changed. |
| PR-scorchkit-optional-app-gate-parity-001 | Knowledge register | Yes, preserve current browser and console checks. |

## What happened

The roadmap now links its historical release evidence separately. The current
queue, closed tickets, published tools and access checks answer different
questions. Checked local links and the public workflow before validation.

## Novel findings

Skill instructions can outlive a published operation. A working connector or
an account-level advisory also gives incomplete information about a particular
model. Validate the narrow claim on the same surface a reader will use.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-stale-workflow-docs-001 | Planning instructions outlived discovery. | Cross-check of the workflow guide and shared router. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-surface-specific-guidance-001 | Verify public guidance against discovery on the intended surface. | A skill list or connected account cannot confirm a tool or model is usable. |

## Effectiveness

4 of 5. Earlier release evidence helped preserve the isolated-client boundary.
A separate comparison with the public catalog exposed stale skill assumptions.
