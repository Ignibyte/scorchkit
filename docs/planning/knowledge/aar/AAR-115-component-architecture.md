---
aar: AAR-115-component-architecture
ticket: TICKET-115
pipeline: component-architecture
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-115 — Describe the project components and their trust boundaries

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| AAR-113 and PR-scorchkit-kit-preflight-001 | Pipeline recall and source review | Source layout and preflight alone do not show what an installed client actually invokes. Follow a receipt through the launcher and service and check the pinned kit after restart. |

## What happened

Verified the component map against all four image identities and the README walkthrough in two shells. Both briefs survived restart.

## Novel findings

The assigned reviewer can be a child. The launcher runs the job and the runtime decides whether its result counts.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-component-architecture-001 | A single example suggested the manager was the only possible submitter. | A01 source and installation review |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-component-architecture-001 | Trace one complete action and check the delegated path before naming the responsible role. | Checking the actual commands and delegated case kept distribution identity, execution and permission distinct. |

## Effectiveness

5 out of 5. Checking the actual commands and delegated case kept distribution identity, execution and permission distinct.
