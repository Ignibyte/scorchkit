---
aar: AAR-117-component-doctor
ticket: TICKET-117
pipeline: component-doctor
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-117 — Report observed component identities and readiness in doctor

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-component-binaries-001, AAR-110 and AAR-111 | Pipeline recall and source review | A pinned archive and a prior client rehearsal cannot prove a running service or an active grant. Inspect the actual services and retain the established status checks. |

## What happened

Confirmed five component identities with and without installed clients. Stopped and mismatched services failed without partial readiness output. No client or job started.

## Novel findings

The shell is the actual report builder executable. The builder script has a separate identity. The original database requires the records and shared socket mounts.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-component-doctor-001 | Checking only a parent mount could overstate the health of the original project database. | A03 source and installation review |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-component-doctor-001 | Check the service image, Docker health, complete expected mount set, original binding and live service reply before describing a ready project. | Preflight checks and host detection prove limited facts. The new fault cases exercised service and storage mismatches independently of the launcher seal. |

## Effectiveness

5 out of 5. Preflight checks and host detection prove limited facts. The new fault cases exercised service and storage mismatches independently of the launcher seal.
