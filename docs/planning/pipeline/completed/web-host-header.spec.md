---
title: Let the operator set the Host header and re-pin the worker
pipeline_id: cf7f187e-ca6a-4f91-a92d-d4ccab9aafe2
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-126
ticket_doc: docs/planning/tickets/closed/TICKET-126-web-host-header.md
aar: docs/planning/knowledge/aar/AAR-126-web-host-header.md
created: 2026-12-24
---

# Let the operator set the Host header and re-pin the worker — spec

## Intent

The first cross-VM offensive run (lotline-php, 2026-12-24) was blocked by a tool gap, not the model:
the `web_request` worker forces `Host: host:port` and reserves the Host header, so a name-based
virtual host (nginx `server_name localhost`, 403 to anything else) is unreachable. Let the operator
supply a Host header so vhosted targets can be assessed. This stays one request = one ledger entry, so
it is the accountability-preserving kind of capability (ground rule 4 OK, unlike a cookie jar). Because
the worker image is digest-pinned and attested, shipping it is a full worker re-pin + runtime rebuild
+ kit release.

## Scope

- In:
  - `web.rs`: accept a caller-supplied `Host` header (use it verbatim; auto-generate `host:port` only
    when absent). Keep Content-Length/Connection/Transfer-Encoding reserved. No header injection (the
    existing value charset check already forbids CR/LF).
  - Rebuild + re-pin the worker image (`worker.id` -> new digest; old digest -> `PREVIOUS_WORKER`).
  - Rebuild the runtime and cut a new kit release (version bump); upgrade the lab project.
  - Update the TICKET-124 guard to the new reserved/settable split; add a persona line.
- Out: following redirects or keeping cookies (still forbidden); any change to the TCP destination
  (the connection still goes only to the engagement-authorized target); multi-model loop work.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the caller supplies a Host header, the worker shall send exactly that Host and no auto-generated one; when absent it shall send `host:port`. | Rust test in web.rs. |
| REQ-002 | The worker shall keep Content-Length/Connection/Transfer-Encoding reserved and must not grow a cookie jar or auto-redirect. | Updated offline guard. |
| REQ-003 | The engine shall accept only the re-pinned worker digest (current `WORKER`) or `PREVIOUS_WORKER`. | worker.id + PREVIOUS_WORKER updated; delivery gate green. |
| REQ-004 | The TCP connection target is unchanged by the Host header (no scope escape). | Code review + web.rs test connects to spec.host regardless of Host header. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Host becomes caller-settable; framing headers stay reserved. | Host is a routing header the operator legitimately needs for vhosts; it is not request framing we must own. |
| 2 | Full worker re-pin + runtime rebuild + kit release to deploy. | The worker image is digest-pinned and attested; there is no honest hot-swap. |
| 3 | The Host header never changes the TCP destination. | Scope is the connected target (engine-authorized); Host only routes within it. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-126-web-host-header.md`
- AAR: `docs/planning/knowledge/aar/AAR-126-web-host-header.md`
- Architecture: one-line web.rs change (caller Host) + worker re-pin (worker.id/PREVIOUS_WORKER) + runtime rebuild + kit `1.3.31` release + lab upgrade; guard + persona updated.
- Driver: the cross-VM run `eng-lotline/20261224T035917Z` (403-walled by the forced Host).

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
