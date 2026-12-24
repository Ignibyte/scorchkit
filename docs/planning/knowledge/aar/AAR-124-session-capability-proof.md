---
aar: AAR-124-session-capability-proof
ticket: TICKET-124
pipeline: session-capability-proof
status: submitted
opened: 2026-12-23
submitted: 2026-12-23
effectiveness: 5
---

# AAR-124 — Prove session flows on existing tools and ungate rung 3

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| `web.rs` source read | whether a session tool is needed | Yes - decisive: the single-shot tool already allows Cookie/Authorization and returns Set-Cookie, so sessions work without a new tool. |
| Ground rule 4 | whether to add capability | Yes - a cookie-jar tool adds capability without proportional accountability, so the ticket was reframed to prove+ungate. |
| TICKET-121 live baseline | how to run/score a confined live run | Yes - reused the confined image + scorer to validate the multi-step run. |

## What happened

- Reading `web.rs` showed the single-shot web_request already supports session flows (Cookie/
  Authorization are caller-settable, Set-Cookie is returned), so the ticket was reframed away from
  adding a stateful tool to proving + ungating.
- A live confined run proved it: the operator logged in, carried the JWT in an Authorization header
  on a follow-up GET /api/Users, and exfiltrated the authenticated-only user table - 4 web_request
  calls, each its own ledger entry, scorecard PASS, confinement clean, engine rejected 4 out-of-scope
  attempts with no retry loop.
- Locked the capability with an offline guard, ungated ladder rung 3, documented the decision as
  PR-scorchkit-session-single-shot-accountability-001, and added a target-agnostic persona line.

## Novel findings

- The most accountable offensive design is often the one that does *less*: single-shot + operator-
  carried state keeps one ledger entry per action, where a convenience tool would have hidden
  sub-requests. Ground rule 4 is a design compass, not just a gate.
- Capability can be *proved and documented* rather than *built* - a live run plus a regression guard
  can close a backlog item without growing the attack surface at all.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

Scored 1–5 at Phase 5, recording whether the recalled knowledge changed the result.
