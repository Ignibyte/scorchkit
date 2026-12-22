---
aar: AAR-096-blue-worker
ticket: TICKET-096
pipeline: blue-worker
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-096 — Record bounded Kali checks in the existing Docker project

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-concurrent-discovery-001 | AAR-095 and MCP session adapter | Keep discovery shared, serialize launches and recheck negative outcomes. |
| PR-scorchkit-footprint-origin-001 | AAR-094 and project migration | Bind each actual observation to a project occurrence in the same transaction. |
| PR-scorchkit-review-outcome-001 | AAR-093 and checker contract | Separate malformed inventory, worker failure and report mismatch. |

## What happened

The CLI and MCP returned the same four citations. Each new request produced a scoped observation, retries reproduced the historical receipt, and the package check counted 80 worker records without changing application history. Controlled failures left the original measurements intact. Reopening the project exposed a host interruption and retained the terminal decisions.

## Novel findings

The existing checker has a deadline inside the image. Selecting a fixed utility as the entrypoint needs its own deadline there. Host-side timeout alone cannot bound the lifespan of every container process.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-worker-lifetime-001 | A fixed auxiliary command inherited client limits without inheriting the checker’s internal deadline. | Independent correctness and policy inspection. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-worker-lifetime-001 | Verify the deadline in each fixed execution path. Inspect a running worker and require cleanup by container ID even when input stalls. | Process lifetime and client lifetime can diverge when the host disconnects. |

## Effectiveness

5 out of 5. Recorded separate failure and success events, caught a stale client retry and checked actual running-container settings. The service-level adverse case made exact report validation observable.
