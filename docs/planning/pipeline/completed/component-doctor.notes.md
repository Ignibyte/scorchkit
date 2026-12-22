---
title: Report observed component identities and readiness in doctor — notes
pipeline_id: 92aa1285-82b6-4d42-a7af-9e0f107c5da1
---

# Report observed component identities and readiness in doctor — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. PR-scorchkit-component-binaries-001, AAR-110 and AAR-111 informed the plan. A pinned archive and a prior client rehearsal cannot prove a running service or an active grant. Inspect the actual services and retain the established status checks.
- The operator approved the component work and lab installation, delegated routine decisions and authorized shelving TICKET-114. Proceed with A03 in the single pipeline. Use fictional inputs only and leave existing projects outside the selected lab alone.

## Phase 2 — Design

- Design confirmed under the same delegation. Existing JSON readers must continue working. Do not start a measurement or provider session to show status.
- Add a components object to successful doctor replies while keeping all prior keys. Existing launcher consumers rely on kit, status, enforcement, omp and tmux.
- Check Compose identity, image, health and original records mount before reporting readiness. A matching tag alone does not verify the database that is running.
- Report disposable images as verified and distinguish host detection from service authority. Diagnosis must never launch a job or contact a provider.
- Change installer/containers.py, installer/__main__.py, tests/kit.py, current documentation and package version. Reuse the bounded local Docker interface and existing audit events.
- Exercise the installed command against healthy and stopped projects, stale and missing images, changed service health and volume, clean and equipped clients. Ensure failure emits no partial readiness result. Run both gates.

## Phase 3 — Implement

- Added component facts to the installed doctor's existing response. The launcher uses the verified seal, host platform, project lock, image IDs, running service health, original read-write database mount and runtime status response. The Docker template selects only required fields.
- Updated the guide and local candidate to 1.3.18. Extended kit.py with public CLI scenarios for client detection without invocation, missing and stale images, wrong live services, health, storage and stopped projects.
- No additional grants, persistent service, provider use or change in the output on failure.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Integrity | A matching parent mount could hide nested data storage. The service socket bindings were not checked. | Medium | Require the complete expected volume sets and access modes, including the shared project socket. Add nested and incorrect socket fixtures. |
| 2 | Correctness, simplification and policy | The builder entry point runs sh with a read-only script. | Low | Report both fields and compare them to the image configuration without running a job. |
| 3 | Policy | Existing status may carry project metadata. | Info | Retain the original response and privacy warning. New component facts omit project IDs, host paths, environment and credentials. |

## Phase 4 — Validate

- Installed and tested local ARM64 kit 1.3.18, SHA-256 b0e175ca4ed7dbf86c47dd5268d691e1f085f1c43657f4b7428b6e4844709621. Ran integrations/project/tests/kit.py against the extracted payload and real previous 1.2.0 launcher.
- Invoked create, doctor, defense-history, capabilities, down, doctor, up and doctor in a disposable home with OMP and tmux. Observed two healthy services, two idle images, matching platform and image facts, no new attempt, no grant and unverified session. A stopped project refused and the component report was unchanged after restart.
- The isolated installer suite also passed without host clients and with a detectable client that must never be invoked. Checked the builder command against image inspect. Stale and missing images, swapped service images, unhealthy runtime, missing storage, overlay and socket mismatch all refused without a partial report or refreshed context. Repeated prior rollback and recovery exercises.
- just check passed on the final change. Verify the validation and post-archive receipts with the full gate. No live providers or deployment in this step.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.37% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the change log, roadmap, intake and knowledge register. Confirmed five component identities with and without installed clients. Stopped and mismatched services failed without partial readiness output. No client or job started.
- Submitted AAR-117. Close with the repository pipeline and run the full gate again after archival. The local 1.3.18 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A script was described as the executable. | The logical job name obscured the shell entry point. | Separate the interpreter and script. | Check each field against the installed image. |
| 2 | A parent volume did not prove the full data path. | The first inspection selected one mount only. | Check both mount sets. | Exercise changed, overlaid and disconnected storage bindings. |
