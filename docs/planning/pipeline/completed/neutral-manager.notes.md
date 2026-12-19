---
title: Keep manager and specialist subagents independent of Codex and Daybreak — notes
pipeline_id: 2f6e572f-323d-403a-b933-50aae59941b8
---

# Keep manager and specialist subagents independent of Codex and Daybreak — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge: No active bulletins. AAR-057 requires independent release checks. AAR-049 retains bounded replies on an immutable base. Use existing terminal notices for portable replay.
- Operator confirmation: Owner approved removal, rejection of old Codex configs with guidance, and preserving the manager, subagents, closer and history.

## Phase 2 — Design
- Operator confirmed the proposed host-run design with opt-in Claude and offline replay.

- Any host capable of distinct sessions runs the manager, tenancy, session, audit, build and separate closing reviewer. Keep assignments, digest checks, independent authors, consent, redaction, authorization, explicit terminal notices and checkpoint replay. Report a refusal as an unresolved assignment with the safe reason or "provider supplied no reason". No automatic rerouting, new provider, inference transport, subprocess or grant.
- Replace vendor metadata with a ScorchKit release manifest and role descriptors. Preserve the six workflows, operation boundaries, negative contract checks and separate MCP catalogs. Repin after the inventory change. Retire the live Daybreak skill. Use a neutral saved findings schema for new records and accept the historical schema only for offline replay with its original provenance.
- Disable built-in AI by default. Reject retired provider names, Codex binaries and ambiguous enabled configs with migration instructions. Keep the existing Claude adapter explicit. Host-managed review does not require a CLI model adapter. Do not alter private host settings or historical plans.
- File manifest includes AGENTS.md, CLAUDE.md, README.md, active guides, architecture, roadmap, tutorials, CHANGELOG.md, .agents/skills, plugins/scorchkit, bin/{gate,host-contract}.sh (rename codex-plugin-contract), crates/scorchkit-{config,agent,cli,mcp}, src/{ai/provider,cli/doctor,cli/readiness,cli/controls/host,cli/imported,imported}, corresponding tests and fixtures.
- Regression plan covers fresh init, retired and ambiguous configs, explicit provider selection, release drift, package selftest, offline new and historical imports, partial panel, independent closure, terminal replay and unchanged MCP boundaries. Run just check and both validation gates. Doctor reports PostgreSQL unavailable at preflight.

## Phase 3 — Implement

- Removed the legacy CLI invocation and default selection, preferred manifest key, live findings connector and vendor package descriptors. The reviewed package now uses manifest.json and role.yaml. Added disabled defaults, migration errors, neutral imports with distinct provenance, manager refusal instructions and host guides. Changed the contract checker and matched the release assets. Kept the six workflows, separate manager and five reviewer sessions.
- To make the approved handoff observable across hosts, extended src/controls/panel.rs and tests/cli/controls/handoffs.rs with bounded refusal, timeout, availability and policy categories. No untrusted provider text enters snapshots. Historical schema and exact hash inputs survive. No private host settings changed.
- Initial compile exposed an omitted config field and a moved test set. Fixed both. Targeted runs required loopback binding outside sandbox. The 110 CLI, initialization and report tests passed before extending the handoff categories.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | Direct Rust callers could enable the disabled kind and get unavailable. | medium | Fixed provider factory to select the no-op adapter unless explicitly enabled and Claude. |
| 2 | Safety | A plain repository review label could match explanatory prose. | medium | Require delimited tokens and reject three distinct missing-label fixtures. ShellCheck and package selftest passed. |
| 3 | Data integrity | Origin changes legitimately change case IDs and heads. Terminal output no longer named the origin. | medium | Keep original hashes for historical input, display the origin and assert separate case keys plus identical counts. |
| 4 | Simplification | Two manual defaults and dead branches remained after adapter removal. | low | Derived defaults and kept a single optional CLI implementation. |
| 5 | Correctness | Earlier gap categories could not distinguish an unexplained refusal from missing data. | medium | Add closed reason codes to the existing gap object. Keep free text out of snapshots. |

## Phase 4 — Validate

- Ran `scorchkit review-host --manifest` and `scorchkit review-controls --fixture < tests/fixtures/controls/panel.json` on the local all-features build. Replayed the same fixture with one panel.gaps entry using the emitted SESSION assignment ID and reason refused_without_reason.
- Expected and observed 23 release files, only review-findings and review-controls for the saved reader, four roles, zero replies and blocked closure. Replay distinguished SESSION refused_without_reason from three missing replies. Public integration also kept three replies on each gap category.
- Development gate initially blocked by sandbox network and loopback limits. With access, 12 extension catalog cases failed on the macOS temporary path alias. All 22 passed using TMPDIR=/private/tmp. Use that canonical directory for just validate with a disposable loopback PostgreSQL 16 database. The receipt is generated by the gate and checked on transition.
- No delivery skips requested. No live model or private evidence was used.
- First validation lacked pg_dump. Used actual PostgreSQL 16 tools via docker exec and streamed temporary files for upgrade and restore tests. Next gate passed 17 checks including 63.95% line coverage but lacked Node on PATH. All six direct UI checks passed with local Node 24, Chrome and a matching temporary driver. Repeat the full gate with these tools.

## Phase 5 — Complete

- Updated host setup, role guidance, saved import, CLI configuration, README, roadmap, research cross-reference, architecture, change log and knowledge register.
- Submitted AAR-061 on 2026-12-18. Pre-archive just validate passed 20 checks, zero skips, 63.92% line coverage. Receipt verified by transition.
- Archive through pass complete and rerun just validate for delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
