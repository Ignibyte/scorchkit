---
title: Review expiry dates on supplied public certificates
pipeline_id: c91e0cb5-e430-4aa9-ae8c-5664ff7f3612
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-105
ticket_doc: docs/planning/tickets/closed/TICKET-105-blue-certificates.md
aar: docs/planning/knowledge/aar/AAR-105-blue-certificates.md
created: 2026-12-22
---

# Review expiry dates on supplied public certificates — spec

## Intent

Add a fixed offline X.509 public certificate date reader. Evaluate the packaged OpenSSL executable against the existing library path. Bind the evaluation clock and warning window to the review. Return validity dates, window state and a reference without raw names or certificate bytes. Reuse CONFIG instead of creating another agent.

## Scope

Only operator-supplied public certificates. Reject private keys, unexpected mixed bundles, unbounded inputs and ambiguous chains. No hostname lookups, handshakes or trust-chain claims.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a certificate and reference time are supplied, ScorchKit shall return its position relative to the approved renewal window. | Check before validity, current, expiring soon, boundary and expired fixtures at a fixed clock. |
| REQ-002 | When a certificate changes or the clock crosses a policy threshold, ScorchKit shall reassess the affected date question. | Advance a fixture clock with a constant source revision, then replace the deployment record. |
| REQ-003 | When input contains private material or an ambiguous document, ScorchKit shall reject it without exposing its contents. | Use synthetic invalid markers, multiple documents and oversize data. Inspect output and audit for canaries. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Accept one selected public X.509 certificate up to 16 KiB in DER or a single strict CERTIFICATE PEM. Use the repository x509-parser version and skip extension interpretation. | The pinned ARM64 worker lacks /usr/bin/openssl. The in-process parser has no command, network, update or worker dependency. |
| 2 | Pin digest, deployment, environment, Unix second and warning window to the accepted plan. Record the exact date result and next transition. | Retain the earlier clock and receipt. A changed question or deployment requires a fresh measurement with no automatic carry-forward. |
| 3 | Require current build membership. Establish only a current, outside-window observation at the reference time. | An expiring, expired or premature certificate leaves follow-up with CONFIG. No trust, name, transport or formal control conclusion. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-105-blue-certificates.md`
- AAR: `docs/planning/knowledge/aar/AAR-105-blue-certificates.md`
- [Exploration ledger](../../../architecture/exploration-ledger.md), [time library](../../../../crates/scorchkit-time/src/lib.rs) and [B10](../completed/blue-configuration.notes.md).

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
