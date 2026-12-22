---
aar: AAR-093-defense-local
ticket: TICKET-093
pipeline: defense-local
status: submitted
opened: 2026-12-21
submitted: 2026-12-21
effectiveness: 5
---

# AAR-093 — Run offline inventory checks and cited reviews independently of OMP

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-managed-criterion-001 | Knowledge register and managed review guide | Separate measured fields from overall security claims. |
| PR-scorchkit-platform-001 | 091 installer notes | Check the local daemon and image identity. |
| AAR-092 | Distribution notes | Keep signed release contents intact. Test clean installs and collisions. |

## What happened

An independent local Docker worker counted the same four inventory formats and measured
declarations without disclosing raw data. The project-local Codex client discovered and
called all three bounded operations on a fictional inventory without a model turn.
The Mac installation preserved the older project histories. No published asset changed.

## Novel findings

The same report can reproduce exactly while important metadata is missing. Show the
metadata assessment separately from the replay decision. A successful MCP handshake
alone also cannot prove the tools ran. The acceptance program checks each result.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-review-outcome-001 | One error response covered both a changed report and a check that did not run. | Independent correctness inspection. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-review-outcome-001 | Verify actual calls and distinguish unavailability, invalid input and replay mismatch. | A missing result provides no evidence of a mismatch. |



## Effectiveness

5 out of 5. Existing citation and installation lessons enabled a real Codex trial with no changes to the signed project kit.
