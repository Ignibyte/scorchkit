---
title: INTAKE-blue-certificates
status: promoted
created: 2026-12-21
ticket: TICKET-105
pipeline_spec: docs/planning/pipeline/completed/blue-certificates.spec.md
---

# Review expiry dates on supplied public certificates

**B11** · [Blue Team roadmap](INTAKE-blue-team-review.md#delivery-order) · Configuration reviewer

Depends on [B03](../tickets/closed/TICKET-096-blue-worker.md), [B04](../tickets/closed/TICKET-097-blue-ledger.md), [B10](../tickets/closed/TICKET-104-blue-configuration.md).

## Problem or opportunity

Certificate renewal planning needs a dated observation bound to the correct deployment.

## Proposed outcome

Add a fixed offline X.509 public certificate date reader. Evaluate the packaged OpenSSL executable against the existing library path. Bind the evaluation clock and warning window to the review. Return validity dates, window state and a reference without raw names or certificate bytes. Reuse CONFIG instead of creating another agent.

Reuse or review [defense.py](../../../integrations/defense/defense.py) · [lineage.rs](../../../src/controls/lineage.rs) · [lib.rs](../../../crates/scorchkit-time/src/lib.rs).

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a certificate and reference time are supplied, ScorchKit shall return its position relative to the approved renewal window. | Check before validity, current, expiring soon, boundary and expired fixtures at a fixed clock. |
| REQ-002 | When a certificate changes or the clock crosses a policy threshold, ScorchKit shall reassess the affected date question. | Advance a fixture clock with a constant source revision, then replace the deployment record. |
| REQ-003 | When input contains private material or an ambiguous document, ScorchKit shall reject it without exposing its contents. | Use synthetic invalid markers, multiple documents and oversize data. Inspect output and audit for canaries. |

## Scope notes

Only operator-supplied public certificates. Reject private keys, unexpected mixed bundles, unbounded inputs and ambiguous chains. No hostname lookups, handshakes or trust-chain claims.

Follow the [shared acceptance rules](INTAKE-blue-team-review.md#acceptance-for-every-ticket). Next in the proposed sequence is [B12](../tickets/closed/TICKET-106-blue-controls.md).
