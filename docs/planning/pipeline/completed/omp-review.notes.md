---
title: Deliver the eight OMP milestones for offline review and rehearse in tmux — notes
pipeline_id: 89b3930b-bcbc-40cc-9493-4c4aa28f8dd8
---

# Deliver the eight OMP milestones for offline review and rehearse in tmux — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge: No active bulletins. Keep previous uncommitted work. AAR-061 and AAR-057 call for matched skills and replay preserving original identity.
- Operator confirmation: /goal requests all eight proposed milestones and a driven tmux demonstration. Build-only boundary remains in effect.

## Phase 2 — Design
- Operator approved the design and requested completion including tmux. Use independent strict OMP child sessions per the probe below.

- Architecture: qualify official arm64 v19.8.4 in private staging with a digest pin. A native OMP extension owns commands, typed decisions and isolated OMP child sessions. Use strict schemas and recheck identity, bounds and provenance before applying model opinions. Preserve the existing CLI as the offline truth for handoff and coverage. No new published MCP functions, embedded provider keys or live accounts. Keep a local synthetic provider for compatibility checks. No automatic model fallback.
- File manifest: integrations/omp (TypeScript commands, review, protocol, provider fixture, packaging and public tests), bin/gate.sh, README, guides, architecture, roadmap, change log and pipeline records. Reuse .agents/skills instructions byte for byte. Keep engine contracts backward compatible.
- Bound local subprocess and file access to pinned tools, private operator-selected staging, short-lived children, bounded data, explicit permissions and audit events. Restrict simulated inference to loopback with no credentials or private evidence. No remote evaluation. Verify checkpoint identity and reject stale or duplicate replies.
- Regression test plan: public CLI and extension tests with valid, malformed, interrupted and missing replies, incorrect pins, redacted diagnostics, budget, independent closing, exact replay, fresh package and tmux. Use existing signed repair and reopening fixtures. Run just check, just validate, archive, repeat validation and verify receipt.

### Capability evidence from 2026-12-19

- Verified official omp-darwin-arm64 v19.8.4 (SHA-256 cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8). tmux 3.8, private server sk062, isolated HOME, synthetic OpenAI-compatible loopback chat completions. No account, repository context or operational data. Used a single object with required boolean ok, no unknown properties.
- OMP print mode with --no-tools --output-schema exposed yield alone. Returning yield arguments with a bare ok failed. Wrapping the object in data returned {"ok":true} and exit 0. A string in place of the boolean produced schema_violation and exit 4.
- The custom task agent probe showed parent exit 0 even when the child failed with "Tool yield not found". A separate call with a strict per-item outputSchema, blocking agent, explicit yield tool and output frontmatter reported completed for the plain string "boolean". Treat this as observed behavior of the tested configuration, not a universal OMP guarantee.
- Therefore use the native extension to coordinate fresh OMP processes for subagents. Pin each role, child response shape, session and approved assignment externally. Never infer success from parent exit status, a task summary, or the absence of a refusal. Check semantic identity and Rust replay before advancing. The headless contract is documented in omp --help. Compare the [task reference](https://github.com/can1357/oh-my-pi/blob/v19.8.4/docs/tools/task.md) and [extension API](https://github.com/can1357/oh-my-pi/blob/v19.8.4/docs/extensions.md).
- Proposed tmux acceptance: load a clean interactive instance, show doctor, begin a synthetic panel, force a partial reply set, restart the host, resume exactly the remaining assignment, request a separate closer, compare the exported formal results against independent Rust replay and show cost diagnostics. Reject a stale checkpoint, invalid response, conflicting identity and budget exhaustion without claiming coverage.

## Phase 3 — Implement

- Resumed after the handoff. Read AAR-061, host readiness, the specialist guide, knowledge register and plan. No active bulletins. Rebuilt the all-features CLI and verified 23 manifest entries. The public repair suite passed four tests.
- The installer now binds the Apple silicon OMP digest, six effective skills, release files and selected Rust reader to an external pin. Added a native command, Node controller, synthetic SSE transport, bounded isolated sessions, journal, public integration tests, gate 23 and Apple silicon CI. The Rust reader stays unchanged.
- The first draft allowed automatic reasoning probes. Setting reasoning to false in the synthetic model removed those requests. Reject any additional completion attempt. Initial public suite passed the restart, negative transport and replay cases. Extended the journal checks for changed history and tail loss, then reran just check with all 14 fast checks green. TypeScript 5.9 with strict null checks passed.
- The UI delegates subprocess and file ownership to its local Node controller over a private Unix socket. OMP rejects combining --no-tools and an explicit extension. The interactive host disables active tools, has no outbound IP access and only children use strict --no-tools. Qualification covers macOS arm64 only. Other platforms still run the Rust repair contract. CI adds a dedicated Mac job.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Manager hold looked like a successful dispatch. Timeout was classified before its deadline. | medium | Display the decision, give hold a distinct summary and require the actual worker deadline in the public suite. |
| 2 | Safety | Interactive interruption could strand a controller lock and workers. | high | Use an OS-released lock, forward signals and exercise termination during a two-worker batch followed by recovery. |
| 3 | Data integrity | A renamed round could replay under another name. The duplicate-session test also changed a completed event. | medium | Bind name in every digest. Test renaming and duplicate a session on the newest intent with a matched head. |
| 4 | Simplification | Duplicate CLI verification and order-sensitive JSON comparison. | low | Verify once per command, once before UI startup and compare response objects structurally. |
| 5 | Safety | Initial Rust execution preceded measurement. Capability and OS limits needed documentation. | medium | Verify a separately supplied engine pin before execution, test mismatch and document trusted filesystem and Unix socket access. |

## Phase 4 — Validate

- Ran node integrations/omp/test.ts with the pinned OMP and rebuilt Rust executables. The public suite passed, including interruption, negative schemas, provider errors, cold restart and clean installation. Four Rust repair scenarios passed.
- Personally drove /scorch doctor, review rehearsal 8 refusal, usage, quit, restart, status, resume, close, agents, report and usage in tmux. See [sanitized proof](../../../guide/omp-rehearsal.md).
- Expected three opinions and an explicit SESSION gap, then only SESSION and CLOSE. Observed exactly seven unique sessions, two open cases, zero verified controls and an empty sorted diff with an independent Rust replay.
- Run just validate with a disposable PostgreSQL 16 database, actual client tools, canonical scratch, pinned OMP and browser driver. The phase transition requires the current DIFF receipt.
- First pre-archive gate passed 19 checks including OMP and 63.94% line coverage. Gates 17 and 18 failed because ChromeDriver was absent from PATH and SCORCHKIT_BROWSER was unset. Selected the installed Google Chrome 159 and matching ChromeDriver 159, then repeated the full command without changes to those checks.
- No delivery skips requested. The macOS arm64 host is the only OMP qualification platform. No live inference or target effects.

## Phase 5 — Complete

- Pre-archive DIFF validation passed all 21 gates with zero skips and 63.93% line coverage. The pipeline verified its matching receipt.
- Updated README, operator guide, sanitized proof, architecture and safety boundaries, development instructions, roadmap, historical handoff, changelog and knowledge register.
- Submitted AAR-062 on 2026-12-19. Archive with pass complete, then rerun the DIFF gate and verify the new receipt.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Extra requests preceded the assignment. | Model capability inference. | Declare reasoning support and bound the simulator. | PR-scorchkit-omp-worker-001 |
| 2 | Crash recovery could block. | A directory lock survived its process. | OS-released exclusive lock and real termination test. | PR-scorchkit-omp-journal-001 |

## Historical account handoff before implementation resumed

- Operator requested a portable goal before switching accounts. See [the full goal and resume prompt](../../OMP-GOAL.md). The design approval remains recorded above.
- Added untested drafts in integrations/omp for release inventory, staging, schema validation, role briefs and simulated child inference. Installer dependencies, orchestration, extension entry point, tests, documentation, proof and delivery remain open. The preliminary tmux protocol checks were independent of these drafts.
