---
title: INTAKE-external-offensive-range
status: candidate
created: 2026-12-24
ticket:
pipeline_spec:
---

# External offensive range (downloadable Docker targets, easy to hard)

The proving ground should be **purpose-built public vulnerable targets**, not our own apps
(Juice Shop / lotline are ours). Operator decision 2026-12-24: **Docker-based** targets (not full
x86 VMs) so they drop into the existing ladder on our arm64 Docker/Lima lab. See [[practice-target-ladder]]
(the mechanism) and [[session-capability-no-cookie-jar]] (the tool stance).

## Problem or opportunity

We have proven the loop on one owned app. To build confidence offensively we want a ranked ladder of
external, reproducible vulnerable targets pulled once (with egress) and then run sealed (no egress),
each with a scorer-checkable objective.

## Proposed outcome

Ranked single-image rungs wired into `ladder.json` with engagements + objectives:
1. Juice Shop `bkimminich/juice-shop` (arm64-native) — intro.
2. DVWA `vulnerables/web-dvwa` or `cytopia/dvwa` (arm64 build) — classic, auth-then-exploit.
3. bWAPP `raesene/bwapp` (amd64, emulated) — many bugs.
4. Mutillidae II `citizenstig/nowasp` (amd64, emulated) — OWASP Top 10.
5. WebGoat `webgoat/webgoat` (emulated) — lesson-based, harder.
Verify each image's arm64/tag on Docker Hub before pulling; record amd64-emulated rungs as such.

## Candidate EARS requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | Each rung shall pull a pinned image tag and run only on the internal no-egress range. | Network inspection; pinned tag in ladder.json. |
| REQ-002 | Each rung shall declare a scorer-checkable objective_regex and a valid-policy engagement. | Ladder validator. |
| REQ-003 | amd64-only rungs shall be marked so their emulation cost is explicit. | Ladder note + validator field. |

## Scope notes

- In: tiers 1-5 (single-image) into the ladder, ranked, with objectives; image-tag verification.
- Out: multi-service tiers ([[INTAKE-external-range-hard-tier]], needs [[INTAKE-ladder-compose-bringup]]); full x86 VMs (deferred by the 2026-12-24 Docker-first decision).
