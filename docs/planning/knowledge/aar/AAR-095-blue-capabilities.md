---
aar: AAR-095-blue-capabilities
ticket: TICKET-095
pipeline: blue-capabilities
status: submitted
opened: 2026-12-21
submitted: 2026-12-22
effectiveness: 5
---

# AAR-095 — Show which defensive checks are callable in this project

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-outcome-001 | AAR-093 and checker suite | Track failures distinctly from a successful worker result. |
| PR-scorchkit-footprint-origin-001 | AAR-094 | Never copy an earlier success onto a new input or session. |
| PR-scorchkit-agent-functional-proof-001 | Host readiness and register | Test the real MCP transport and compare returned tools with the session catalog. |

## What happened

On the first run the standalone checker succeeded while the project adapter failed during multiple Codex launches. Shared read locks for discovery and bounded contention for the new operations restored the three calls. The delivery build passed both project rehearsals and the preliminary DIFF gate.

## Novel findings

A real client can open several MCP processes for a single project. A valid list returned by one process cannot attest to work done by another. Keep the observed session binding and a successful run on that binding together.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-concurrent-discovery-001 | Exclusive discovery blocked concurrent client startup even though a sequential stdio test passed. | Isolated Codex app server and project audit. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-concurrent-discovery-001 | Run concurrent read-only discovery through a real host and a second client with reduced grants. Serialize checks against changes and revalidate all outcomes. | The same client can use separate startup and execution processes. |

## Effectiveness

5 out of 5. The actual client exposed a lock conflict missed by standalone checks. Independent inspection also caught stale negative results and missing-file diagnostics.
