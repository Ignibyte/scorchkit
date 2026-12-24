---
title: TICKET-127-external-offensive-range
status: done
ticket_number: 127
type: feature
created: 2026-12-24
closed: 2026-12-24
intake: docs/planning/intake/INTAKE-external-offensive-range.md
pipeline_spec: docs/planning/pipeline/completed/external-offensive-range.spec.md
---

# External offensive range: single-image vulnerable targets into the ladder

## Summary

Add the single-image tier of the external offensive range to the practice-target ladder: four
pinned, public, downloadable vulnerable targets (DVWA, bWAPP, Mutillidae II, WebGoat), ranked
easy-to-hard, each with a valid-policy engagement and a scorer-checkable objective. Mark the
amd64-only targets as emulated so their cost on the arm64 lab is explicit, and teach bring-up and the
offline validator the new arch mark. No live run (Blackfrost 503); objectives are provisional until
their first climb.

## Why

Every live offensive result to date is against one app (Juice Shop, rungs 1 and 2 are two objectives
on the same image). To build offensive confidence we need a ranked ladder of external, reproducible
targets that the climb-and-score harness can run the moment the provider returns. Building the range
needs no model, so it is the right work during the outage (roadmap "Next direction", 2026-12-24).

## EARS Requirements

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | Each added rung shall name a pinned image reference and declare the internal no-egress range, so bring-up pulls a fixed image and runs it sealed. | Validator pinned-image check; `up.sh` publishes no host port; network inspection. |
| REQ-002 | Each added rung shall declare a valid-policy engagement and both an objective and a compilable `objective_regex`. | Validator compiles each regex and checks the policy vocabulary. |
| REQ-003 | When a rung runs under emulation it shall carry `arch: "amd64"` and `emulated: true` (and `up.sh` shall pass the matching `--platform`); a native rung shall not be marked emulated. | Validator rejects a mismatched mark; `up.sh` emits `--platform linux/amd64` for an emulated rung. |
| REQ-004 | The change shall leave the existing rungs and single-image bring-up unchanged for an unmarked rung. | Validator still passes rungs 1–3; `up.sh` single-image path unchanged; delivery gate green. |

## Scope

- In: four single-image rungs in `ladder.json`; optional `arch`/`emulated` rung mark; `up.sh`
  conditional `--platform`; validator arch + pinned-image checks.
- Out: compose / multi-service rungs; `cytopia/dvwa` arm64 split-DB; crAPI and Vulhub; any live run
  or objective confirmation; full x86 VMs; policy/worker/persona/hook changes.

## Locked decisions

- Single-image tier only; arm64 split-DB DVWA and all multi-service targets wait on the compose
  mechanism.
- `objective_regex` authored from documented defaults, provisional until a first live climb.
- Emulation is an explicit, validated rung mark driving a `--platform` flag.
- `arch` optional, defaults arm64-native; existing rungs not rewritten.
- Floating-`latest` images pinned by `@sha256`; versioned images pinned by tag.

## Recon

- Image archs verified on Docker Hub (2026-12-24): `vulnerables/web-dvwa` amd64-only (1.9 tag);
  `raesene/bwapp` amd64-only; `citizenstig/nowasp` amd64-only; `webgoat/webgoat:v2023.8` has arm64;
  `cytopia/dvwa` has arm64 but needs a separate DB (multi-service → deferred).
- `bkimminich/juice-shop:v19.0.0` arm64-native (already rungs 1–2).

## Notes

- Active pipeline: `docs/planning/pipeline/completed/external-offensive-range.spec.md`

## Log

- 2026-12-24: opened.
