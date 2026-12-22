---
aar: AAR-119-component-acceptance
ticket: TICKET-119
pipeline: component-acceptance
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-119 — Verify upgrades and load the new defensive project kit into ScorchKit-Lab

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-component-agent-guide-001, PR-scorchkit-component-binaries-001 and AAR-117 | Pipeline recall and source review | The previous identity transition exposed a real readback failure. Verify both previous kits and the exact candidate archive. The existing lab has a retained example and no assigned review. |

## What happened

Qualified the extracted candidate, staged the native launcher and verified the existing lab after restart. The original storage, history, operator files and shared launcher stayed intact.

## Novel findings

A normal shell and a disposable installer home can select different commands. A private project link makes the choice explicit.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-component-acceptance-001 | The general installation path can activate globally when an installer-managed link is absent. | A05 source and installation review |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-component-acceptance-001 | For a single-project transition verify the existing shared link before installing. Check staging, launcher identity, retained history and other projects after restart. | Checking the exact selected launcher confirmed the existing projects retained their prior executable. Comparing the exercised report with the original citation avoided introducing artificial review history. |

## Effectiveness

5 out of 5. Checking the exact selected launcher confirmed the existing projects retained their prior executable. Comparing the exercised report with the original citation avoided introducing artificial review history.
