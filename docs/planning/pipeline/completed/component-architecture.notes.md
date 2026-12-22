---
title: Describe the project components and their trust boundaries — notes
pipeline_id: c086ad05-8815-48b4-bb6b-8392c968a97e
---

# Describe the project components and their trust boundaries — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. AAR-113 and PR-scorchkit-kit-preflight-001 informed the plan. Source layout and preflight alone do not show what an installed client actually invokes. Follow a receipt through the launcher and service and check the pinned kit after restart.
- The operator approved the component work and lab installation, delegated routine decisions and authorized shelving TICKET-114. Proceed with A01 in the single pipeline. Use fictional inputs only and leave existing projects outside the selected lab alone.

## Phase 2 — Design

- Design confirmed under the same delegation. Keep the current release labels accurate while recording the intended binary identities. Preserve history and links.
- Describe 1.3.16 separately from the intended names. Operators need instructions that match their installed executable.
- Trace a single inventory action from approval to citation. Host Docker access stays outside the service and the worker.
- Edit README.md and docs/architecture/project-runtime.md. Compare with installer session logic, both Dockerfiles, compose.yaml, storage binding and the report builder.
- Rehearse the README blocks in Bash and Zsh, check local navigation, compare the image entry points and verify the brief across a disposable restart. Run both gates.

## Phase 3 — Implement

- Added a navigation diagram to README.md and a component map, one receipt trace and restart guidance in docs/architecture/project-runtime.md. Checked the two sockets, launcher dispatch, service validation and separate report job against source.
- No implementation deviations. The current and proposed executable names are labeled by release status.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness and policy | A child can submit its own proof. | Medium | Assigned reviewer submits. The manager is specific to the example. |
| 2 | Simplification | The builder applies only to custom modules. | Low | Distinguished managed report rendering. |
| 3 | Policy | The published kit lacks this topology. | Low | Labeled the local version in the heading. |
| 4 | Integrity | Moving an intact tree invalidates identity. | Medium | Required the original absolute path. |
| 5 | Integrity | The local seal does not establish origin. | Low | Required a separately trusted digest and named the launcher checks. |

## Phase 4 — Validate

- Ran docker image inspect against all four pinned 1.3.16 manifest references. Observed matching IDs and platforms, the two UID 65534 entry points, the PostgreSQL command and the shell-driven module builder.
- Executed the four README blocks from create through down/up with Bash and Zsh in disposable CLI-only homes. Used the bundled CycloneDX example, one operation grant and fresh request IDs. Both produced the expected two-package citation, matching receipt and three outstanding questions. Both briefs matched after restart. All 27 local navigation checks passed.
- just check passed all 14 fast checks. Run just validate and verify its receipt before completion, then repeat after archival.
- No project deployment, live provider or publication in this documentation step.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.35% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the change log, roadmap, intake and knowledge register. Verified the component map against all four image identities and the README walkthrough in two shells. Both briefs survived restart.
- Submitted AAR-115. Close with the repository pipeline and run the full gate again after archival. The local 1.3.16 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | The example implied manager-only submission. | The diagram generalized the example. | Use the assigned reviewer. | Check delegated submission before describing the general case. |
