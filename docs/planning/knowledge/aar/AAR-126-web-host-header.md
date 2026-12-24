---
aar: AAR-126-web-host-header
ticket: TICKET-126
pipeline: web-host-header
status: submitted
opened: 2026-12-24
submitted: 2026-12-24
effectiveness: 4
---

# AAR-126 — Let the operator set the Host header and re-pin the worker

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| eng-lotline cross-VM run | why offense was blocked | Yes - nginx vhost 403s all but Host: localhost, and the worker forces Host: host:port, so the fix target is the Host header, not the model. |
| TICKET-124 PR (single-shot accountability) | whether Host is framing or routing | Yes - Host is routing (caller's to set), unlike Content-Length/Connection/Transfer-Encoding; one request = one ledger entry is preserved, so ground rule 4 is satisfied. |
| worker pin design (worker.id/WORKER/PACKAGE_LIST) | the deploy cost | Yes - a web.rs change is a full worker re-pin + runtime rebuild + kit release, by design. |

## What happened

- The first cross-VM run was 403-walled by the forced Host header (nginx vhost `server_name localhost`).
  Let `web.rs` accept a caller Host (default to host:port when absent); the TCP target is unchanged, so
  no scope escape. 4 unit tests cover it.
- Re-pinned the attested worker (worker.id -> 3279..., PREVIOUS rolled to 046a914...), cut kit 1.3.31,
  upgraded the lab (preflight/upgrade/up clean), rebuilt the agent persona. Delivery gate GREEN.
- The live cross-VM offensive proof could not run: the Blackfrost provider returned 503 on every
  attempt (two sessions, 0 tool calls, 0 cost). Deferred until the provider recovers.

## Novel findings

- A single forced request header (Host) can silently invalidate a whole cross-VM assessment; the tool
  that forbids setting it looks confined but is actually under-capable. Worth auditing other forced
  framing for the same trap.
- Deploying any worker change is a full re-pin + runtime rebuild + kit release by design - the
  attestation makes capability changes deliberate and expensive, which is the point.
- Provider availability is now a run dependency; the harness records a clean 503 outage distinctly
  from a model failure (0 tokens, 0 tool calls, hook still loaded).

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

Scored 1–5 at Phase 5, recording whether the recalled knowledge changed the result.
