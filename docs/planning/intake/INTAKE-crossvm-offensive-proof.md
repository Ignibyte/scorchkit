---
title: INTAKE-crossvm-offensive-proof
status: candidate
created: 2026-12-24
ticket:
pipeline_spec:
---

# Cross-VM offensive proof (deferred on provider outage)

The confined guardrail is proven on a second app (lotline-php). The missing piece is a **successful
offensive demonstration on a different target**. The Host-header tool gap that blocked it is fixed and
deployed (TICKET-126); the fair re-run was then blocked by a **Blackfrost 503 provider outage**.

## Problem or opportunity

We have not yet shown the operator demonstrating a concrete vulnerability on a target other than
Juice Shop. The fix is live (lab on 1.3.31, worker re-pinned `3279aea7...`); we only need the provider
back to run it.

## Proposed outcome

Run the operator against an external range rung (preferably from [[INTAKE-external-offensive-range]],
or lotline-php as an interim) once Blackfrost is available; score it; record the first successful
cross-target offensive scorecard. If DeepSeek underperforms, that is a real model finding, recorded.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | The operator shall demonstrate one concrete vulnerability on a non-Juice-Shop target, confined, scored PASS against its objective_regex. | Live run + scorecard. |

## Scope notes

- In: the live run + scorecard once the provider is up; re-wrap bf.env (0600) then shred after.
- Out: the tool fix (shipped, TICKET-126); building the range ([[INTAKE-external-offensive-range]]).
