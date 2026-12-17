---
aar: AAR-053-evidence-provenance
ticket: TICKET-053
pipeline: evidence-provenance
status: submitted
opened: 2026-12-17
submitted: 2026-12-17
effectiveness: 5
---

# AAR-053 — Bind control evidence to approved producers and trace distinct observations

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-control-evidence-001 | Knowledge register | Use the exact case, plan and independently selected key. |
| PR-scorchkit-review-coverage-report-001 | Knowledge register | Withdraw reliance only on a currently contributing pass. |
| PR-scorchkit-current-claim-counts-001 | Knowledge register | Count evidence separately from opinions. |

## What happened

The offline reader checks pinned producer sets and independently selected issuer keys. It counts source digests separately from opinions and currently verified controls. The host supplies measured bytes and current revocations. Earlier unextended v1 reports remain readable.

The [validation notes](../../pipeline/completed/evidence-provenance.notes.md) record the commands.
Pre-archive DIFF on Git base `55e25924c5e2` verified worktree
`1d52e69aa18888e3b609a1068a0ce8b8229bb1fd49b1bad393b99c9c7fe22a20`.

## Novel findings

Changing a versioned program without changing its label invalidates the plan. Even if both identities were reviewed for the same plan, moving a signature to the other producer invalidates the signature. Revocation and signature verification answer different questions.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-producer-withdrawal-001 | Bind producer measurements to both the approved plan and signed claim, then withdraw current reliance without rewriting historical checks. | A genuine signature can remain valid after trust in its producer changes. Multiple interpretations can still share one observation. |



## Effectiveness

5. Existing lineage rules preserved negative evidence while the prior claim-count rule kept opinions out of verified coverage.
