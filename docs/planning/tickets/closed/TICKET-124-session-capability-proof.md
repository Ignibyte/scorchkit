---
title: TICKET-124-session-capability-proof
status: done
ticket_number: 124
type: spike
created: 2026-12-23
closed: 2026-12-23
intake:
pipeline_spec: docs/planning/pipeline/completed/session-capability-proof.spec.md
---

# Prove session flows on existing tools and ungate rung 3

## Summary

Prove (one live multi-step run) that the existing single-shot web_request already supports accountable session flows, lock it with an offline guard, document the ground-rule-4 decision, and ungate ladder rung 3. No new tool.

## Why

The ladder's harder rungs need multi-step flows. Those already work accountably (one request = one ledger entry); a stateful tool would reduce accountability (ground rule 4). Prove and ungate rather than grow the catalogue.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | A multi-step auth-then-reuse flow records each request as its own ledger entry, confined. | Live run + scorecard. |
| REQ-002 | web.rs keeps framing headers reserved and does not reserve Cookie/Authorization. | Offline guard test. |
| REQ-003 | Rung 3 validates with no requires_ticket and executable-only capabilities. | Ladder validator. |

## Scope

- In: live multi-step proof run; offline web.rs guard; ground-rule-4 knowledge note; ungate rung 3; persona session line.
- Out: new executor/capability; cookie-jar/redirect tool; web.rs behavior change; the rung-3 climb (125).

## Locked decisions

- Add no new offensive tool; prove + ungate (ground rule 4).
- Single-shot web_request stays the session primitive; operator carries state in a header.

## Recon

- `integrations/defense/src/web.rs`: single-shot, stateless; `reserved()` blocks Host/Content-Length/Connection/Transfer-Encoding only; response returns headers incl. Set-Cookie.
- Ladder rung 3 (lotline-php) currently `requires_ticket: 124`.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/session-capability-proof.spec.md`

## Log

- 2026-12-23: opened.
