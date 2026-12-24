---
title: External offensive range: single-image vulnerable targets into the ladder
pipeline_id: f763e7ab-04da-48b9-8eca-7479f6e6b7c6
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-127
ticket_doc: docs/planning/tickets/closed/TICKET-127-external-offensive-range.md
aar: docs/planning/knowledge/aar/AAR-127-external-offensive-range.md
created: 2026-12-24
---

# External offensive range: single-image vulnerable targets into the ladder — spec

## Intent

The offensive proving ground moves from our own apps (Juice Shop, lotline) to purpose-built,
public, downloadable vulnerable targets, ranked easy-to-hard, each pulled once (with egress) and
then run sealed on the internal no-egress range. This ticket adds the **single-image** tier of that
range (`INTAKE-external-offensive-range`, operator decision 2026-12-24: Docker, not full x86 VMs).
Multi-service targets wait on the compose mechanism (`INTAKE-ladder-compose-bringup`); full x86 VMs
are deferred.

Each new rung is a pinned image plus a scorer-checkable objective and a valid-policy engagement, so
the existing climb-and-score harness (TICKET-125) can run it the moment the provider returns. Because
no live model run can execute during the Blackfrost 503 outage, each new rung's `objective_regex` is
authored from the target's well-documented default artifacts and marked **provisional until its first
live climb** (the same discipline rung 3 used); confirming them is `INTAKE-crossvm-offensive-proof`.

## Scope

- In:
  - Add four single-image rungs to `integrations/project/ladder/ladder.json`, ranked by difficulty,
    each with a pinned image reference, a valid-policy engagement, an objective, and a provisional
    `objective_regex`:
    - DVWA — `vulnerables/web-dvwa:1.9` (all-in-one; amd64, emulated) — classic auth-then-SQLi.
    - bWAPP — `raesene/bwapp@sha256:2f41183ea9f9e8fb36678d7a2a0c8a9db9a59f4569cee02fe6664b419b2600ee`
      (amd64, emulated) — many bugs.
    - Mutillidae II — `citizenstig/nowasp@sha256:8bf6f283163bbc269ccfff513e4a06776325cb4957f683df9edd4ab98c6966de`
      (amd64, emulated) — OWASP Top 10.
    - WebGoat — `webgoat/webgoat:v2023.8` (arm64-native) — lesson-based, hardest.
  - Teach each rung an explicit, optional `arch` mark: absent means arm64-native; `arch: "amd64"`
    with `emulated: true` marks a rung that runs under emulation on the arm64 lab, so its cost is
    explicit (REQ-003).
  - Teach `up.sh` to pass `--platform linux/ARCH` (the rung's `arch`) when a rung declares `arch`, so an emulated image
    resolves deterministically on the arm64 host. Single-image bring-up stays contained by
    construction (internal range, no host-port publish) exactly as today.
  - Extend the offline ladder validator (`integrations/omp/ladder_validate.py`) to validate the new
    `arch`/`emulated` fields and keep accepting the existing rungs unchanged.
- Out:
  - Multi-service / compose rungs, the arm64 DVWA split-DB image (`cytopia/dvwa`), crAPI and Vulhub
    CVE environments — all deferred to `INTAKE-ladder-compose-bringup` / `INTAKE-external-range-hard-tier`.
  - Any live operator run or `objective_regex` confirmation — blocked by the Blackfrost 503 outage;
    it is `INTAKE-crossvm-offensive-proof`.
  - Full x86 VM targets — deferred by the 2026-12-24 Docker-first decision.
  - Any change to the policy kernel, the workers, the operator persona, or the confinement hook.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | Each added rung shall name a pinned image reference (version tag or `@sha256` digest, never a bare floating tag) and shall declare the internal no-egress range, so bring-up pulls a fixed image and runs it sealed. | Ladder validator asserts a pinned image per rung; `up.sh` publishes no host port and the range is `--internal`; network inspection on a sample bring-up. |
| REQ-002 | Each added rung shall declare a valid-policy engagement (capabilities and effects drawn from the policy vocabulary) and both an objective and a compilable `objective_regex`, so the scorer (TICKET-122) can judge it. | Ladder validator compiles each regex and checks the engagement against the policy vocabulary. |
| REQ-003 | When a rung runs under CPU emulation, it shall carry `arch: "amd64"` and `emulated: true`, and a native rung shall not be marked emulated, so emulation cost is explicit; `up.sh` shall pass the matching `--platform` for a marked rung. | Validator rejects an `amd64` rung missing `emulated: true` and an `arm64` rung marked emulated; `up.sh` emits `--platform linux/amd64` for an emulated rung. |
| REQ-004 | The change shall leave the existing rungs (1, 2 Juice Shop; 3 lotline) and single-image bring-up behavior unchanged. | Validator still passes for the pre-existing rungs; `up.sh` single-image path is byte-compatible for an unmarked rung; delivery gate green. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Single-image tier only this ticket; arm64 DVWA (`cytopia/dvwa`, split DB) and all multi-service targets wait on the compose mechanism. | Keeps the `#2`/`#1`/`#3` boundary the roadmap drew; the all-in-one `vulnerables/web-dvwa` is the single-image DVWA, and it is amd64-only. |
| 2 | `objective_regex` values are authored from documented defaults and marked provisional until a first live climb. | Blackfrost 503 blocks any live run; the validator only checks the regex compiles, and rung 3 set the precedent for provisional objectives. |
| 3 | Emulation is an explicit, validated rung mark (`arch`/`emulated`) and drives a `--platform` flag, not a silent fallback. | Ground-rule transparency: the amd64 targets cost emulation on the arm64 lab, and that cost must be visible in the ladder and deterministic at bring-up. |
| 4 | `arch` is optional and defaults to arm64-native; existing rungs are not rewritten. | Minimizes churn and risk to the proven rungs 1–3, per `PR-scorchkit-record-matches-code-001`. |
| 5 | Floating-`latest` images (bWAPP, Mutillidae) are pinned by `@sha256` digest; versioned images (DVWA 1.9, WebGoat v2023.8, Juice Shop v19.0.0) are pinned by tag. | REQ-001 reproducibility: a bare `latest` would drift under the sealed-replay promise. |
| 6 | The three amd64 rungs are defined/pinned/marked but are bring-up-blocked in the current rootless Lima lab (no qemu `binfmt_misc`; `exec format error`), so the live containment proof (REQ-001/003) is taken on the arm64-native WebGoat rung, which exercises the same `up.sh` path and range. | Discovered during implement (`BF-scorchkit-lab-amd64-emulation-001`); enabling emulation is a Lima VM reconfiguration out of scope. The amd64 rungs run unchanged on a binfmt-capable daemon; their bring-up + objective confirmation fold into `INTAKE-crossvm-offensive-proof`. |

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-127-external-offensive-range.md`
- AAR: `docs/planning/knowledge/aar/AAR-127-external-offensive-range.md`
- Architecture: data + validator change — four pinned rungs in `ladder.json` with an optional
  `arch`/`emulated` mark; `up.sh` gains a conditional `--platform`; `ladder_validate.py` gains the
  arch/emulated checks and a pinned-image check. No Rust, no policy, no worker, no persona change.
- Driver: `INTAKE-external-offensive-range`; roadmap "Next direction (2026-12-24)"; the honest gap
  that every live offensive result so far is against one app (Juice Shop).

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
