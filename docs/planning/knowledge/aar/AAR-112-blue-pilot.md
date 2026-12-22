---
aar: AAR-112-blue-pilot
ticket: TICKET-112
pipeline: blue-pilot
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-112 — Verify an approved UCSOS pilot and record rollout decisions

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-private-handoff-001 | AAR-056 | Keep retention, recipient and missing approval decisions explicit. |
| PR-scorchkit-signed-repair-scope-001 | AAR-055 | Check independent evidence against the exact repair, parts and revision. |
| PR-scorchkit-review-control-evidence-001 | AAR-043 | Reuse the issuer and plan reader. |
| PR-scorchkit-explicit-status-baseline-001 | B15 | Bind both the source history and current release separately. |

## What happened

The operator command required current owner approval for the exact evidence bytes. Seven CLI cases and a separate rehearsal with an ephemeral owner reproduced the same citations, withdrawal effects, independent repair outcomes, expiry and report confirmation. The no-approval result consumed no input. The native ARM64 kit remains unchanged and the real pilot is pending.

## Novel findings

A session can have no open work for its declared subset while other release controls have no record. A later signed decision for another case also changes the global history head. The owner needs a separate list of unanswered controls and the receipts for the chosen case.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-pilot-scope-receipts-001 | A complete subset and a global history head could obscure missing evidence and the selected case’s receipts. | B18 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-pilot-scope-receipts-001 | Keep the scope of a workflow decision explicit. Preserve unknown case counts and cite signed receipts for each selected repair part. Recheck permission across input waits. | Missing history and zero cases carry different meanings. A whole-review checkpoint can identify a different case. A stalled input can outlive an approval. |

## Effectiveness

5 out of 5. Public verification exercised actual receipt replay, missing cases, a later unrelated decision, a slow input and withheld permission. Product evidence, live model use and deployment remain outside this readiness result.
