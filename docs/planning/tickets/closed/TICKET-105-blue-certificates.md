---
title: TICKET-105-blue-certificates
status: done
ticket_number: 105
type: feature
created: 2026-12-22
closed: 2026-12-22
intake: docs/planning/intake/INTAKE-blue-certificates.md
pipeline_spec: docs/planning/pipeline/completed/blue-certificates.spec.md
---

# Review expiry dates on supplied public certificates

## Summary

Add a fixed offline X.509 public certificate date reader. Evaluate the packaged OpenSSL executable against the existing library path. Bind the evaluation clock and warning window to the review. Return validity dates, window state and a reference without raw names or certificate bytes. Reuse CONFIG instead of creating another agent.

## Why

Certificate renewal planning needs a dated observation bound to the correct deployment.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When a certificate and reference time are supplied, ScorchKit shall return its position relative to the approved renewal window. | Check before validity, current, expiring soon, boundary and expired fixtures at a fixed clock. |
| REQ-002 | When a certificate changes or the clock crosses a policy threshold, ScorchKit shall reassess the affected date question. | Advance a fixture clock with a constant source revision, then replace the deployment record. |
| REQ-003 | When input contains private material or an ambiguous document, ScorchKit shall reject it without exposing its contents. | Use synthetic invalid markers, multiple documents and oversize data. Inspect output and audit for canaries. |

## Scope

Only operator-supplied public certificates. Reject private keys, unexpected mixed bundles, unbounded inputs and ambiguous chains. No hostname lookups, handshakes or trust-chain claims.

## Locked decisions

- Accept one selected public X.509 certificate up to 16 KiB in DER or a single strict CERTIFICATE PEM. Use the repository x509-parser version and skip extension interpretation.
- Pin digest, deployment, environment, Unix second and warning window to the accepted plan. Record the exact date result and next transition.
- Require current build membership. Establish only a current, outside-window observation at the reference time.

## Recon

Read the B10 scope and selection rules, ledger architecture, time crate and lineage checks. The standalone adapter provides no date operation. Direct execution of /usr/bin/openssl version in the pinned worker with networking and pulls disabled returned executable absent. Reuse the repository library, explicit review clock and existing scoped examination and receipt.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/blue-certificates.spec.md`

## Log

- 2026-12-22: opened.
- 2026-12-22. Verified date boundaries, certificate and deployment changes, mixed input rejection, redacted history and restart with fictional public fixtures. See [inspection and validation](../../pipeline/completed/blue-certificates.notes.md).
