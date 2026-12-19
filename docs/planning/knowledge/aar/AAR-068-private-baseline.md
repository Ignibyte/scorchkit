---
aar: AAR-068-private-baseline
ticket: TICKET-068
pipeline: private-baseline
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-068 — Pin a private saved review to its own product and revision

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-private-handoff-001 | Private review guide | Retain sensitive context outside the project and keep the original input bytes private. |
| PR-scorchkit-host-migration-001 | Ticket 061 | Preserve the original source format and pins when replaying historical records. |

## What happened

Checked a retained scope against its original plan, projection, inventory and history. Reproduced the source report through the current reader. Recorded the comparison privately and provided a public example.

## Novel findings

The control plan, the saved review head, the session snapshot and the product commit each answer different questions. A replay can agree in every field while the release still lacks proof.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Another build occupied the same executable path during validation. The recorded digest caught the change. | Rechecking the baseline during the delivery gate |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-private-baseline-001 | Check the reader binary and input digests independently of the control plan, saved review head and stopped snapshot. | A path can survive a change to the executable. A plan can survive a change to the evidence. |

## Effectiveness

Both independent drift checks rejected the substituted scope. Located the exact build by its original digest, retained it separately and repeated the private and public checks. The baseline, original files and negative results all matched.
