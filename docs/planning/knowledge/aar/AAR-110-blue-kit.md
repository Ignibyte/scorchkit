---
aar: AAR-110-blue-kit
ticket: TICKET-110
pipeline: blue-kit
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-110 — Package a single project with safe upgrades and recovery

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-channel-history-001 | B16 channel recall | Bind interrupted work to the actual predecessor. |
| PR-scorchkit-cold-start-001 | AAR-092 | Rehearse the shipped command in a clean home with a local image load. |
| PR-scorchkit-worker-lifetime-001 | B03 | Keep the existing worker isolation, grants and terminal receipts. |
| PR-scorchkit-footprint-origin-001 | B01 | Restore inventory into a fresh project without importing managed authority. |

## What happened

The candidate ties the existing service, immutable worker, compiler and database to one local package. The verified 1.2 executable opened the same observations after rollback. A managed review survived the return upgrade. A fresh inventory import conveyed no managed authority.

## Novel findings

Preflight can take time. Existing image conflicts belong before command activation. Recheck project files after loading and preserve edits made during the wait. Journal transition state separately from the managed template.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-kit-preflight-001 | Late image checks and early file checks could respectively switch a launcher too soon or miss edits. | B16 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-kit-preflight-001 | Before activation check present tags. Recheck project storage and file hashes after offline image preparation. Use an atomic private journal bound to the project and target. | A valid archive alone cannot describe an installed daemon or concurrent changes to a project. |

## Effectiveness

5 out of 5. Independent inspection led to timing checks and a restartable file transition. The isolated rehearsal covered file conflicts, SQL interruption, missing storage and actual 1.2 project records.
