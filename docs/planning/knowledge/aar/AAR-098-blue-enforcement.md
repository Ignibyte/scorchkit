---
aar: AAR-098-blue-enforcement
ticket: TICKET-098
pipeline: blue-enforcement
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 4
---

# AAR-098 — Enforce review assignments for every agent and subagent across Codex, Claude Code and OMP

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-stop-records-001 | AAR-045 and callback reader | Bind and deduplicate observations. A missing or successful stop cannot close the parent. |
| PR-scorchkit-callback-trial-001 | AAR-067 | Verify a child and its parent independently. |
| PR-scorchkit-review-evidence-ownership-001 | Core history | Keep actor and receipt ownership with each decision. |
| PR-scorchkit-review-stop-reason-001 | B04 | Keep the explicit pause and the live deadline distinct. |

## What happened

Two children competed for one remaining attempt. Only one received a measurement. A separate reply and independent attestation were necessary to complete the review. The clients observed the same service state. Stop and child lifecycle observations carried no authority.

## Novel findings

A protected workflow needs a private measurement path even if the project also offers a legacy history, renderer and backup command.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-managed-occurrence-001 | A managed inventory measurement originally reached unbound inventory history. | B04A self-review of the worker write path. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-managed-occurrence-001 | Keep managed measurements with their protected receipt. Test all unbound history routes after successful execution. | Private receipts must retain verifiable origin across restart without exposing results to an unrelated client. |

## Effectiveness

4 out of 5. Rehearsal confirmed the service contract through the public commands and isolated clients. Native lifecycle hooks and live agent turns have separate evidence requirements.
