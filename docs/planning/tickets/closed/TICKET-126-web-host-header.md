---
title: TICKET-126-web-host-header
status: done
ticket_number: 126
type: feature
created: 2026-12-24
closed: 2026-12-24
intake:
pipeline_spec: docs/planning/pipeline/completed/web-host-header.spec.md
---

# Let the operator set the Host header and re-pin the worker

## Summary

Let the web_request worker accept a caller-supplied Host header (auto only when absent), re-pin the attested worker image, rebuild the runtime, and cut a kit release so a name-based virtual host can be assessed.

## Why

The first cross-VM offensive run was blocked by the forced Host header (nginx vhost 403s everything but Host: localhost) - a tool gap, not the model. Fixing it unblocks a fair cross-VM test.

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | Caller Host is sent verbatim with no auto Host; absent -> auto host:port. | web.rs test. |
| REQ-002 | Framing headers stay reserved; no cookie jar / auto-redirect. | Offline guard. |
| REQ-003 | Engine accepts only the re-pinned WORKER or PREVIOUS_WORKER. | worker.id/PREVIOUS_WORKER + gate. |
| REQ-004 | Host header never changes the TCP destination. | Review + test. |

## Scope

- In: web.rs caller-Host; worker re-pin; runtime rebuild + kit 1.3.31; lab upgrade; guard + persona update; cross-VM re-run.
- Out: redirects/cookies; TCP-target change; multi-model loop.

## Locked decisions

- Host caller-settable; framing headers reserved.
- Full re-pin + runtime rebuild + kit release to deploy (attested worker).
- Host never changes the TCP destination (no scope escape).

## Recon

- Worker pinned by `integrations/project/runtime/src/worker.id` (sha256:046a914...); PREVIOUS_WORKER + PACKAGE_LIST in worker.rs; engine rejects any other digest.
- Kit built by `integrations/project/package.py` (VERSION 1.3.30); worker image must exist by digest before packaging; lab runs release 1.3.30.
- web.rs `reserved()` currently includes host; request() always writes Host: host:port.

## Notes

- Active pipeline: `docs/planning/pipeline/completed/web-host-header.spec.md`

## Log

- 2026-12-24: opened.
