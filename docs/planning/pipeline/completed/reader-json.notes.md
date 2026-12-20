---
title: Reserve the fictional reader budget for compact JSON answers — notes
pipeline_id: b10e7b2e-1ced-43d3-babc-e313d4286cc1
---

# Reserve the fictional reader budget for compact JSON answers — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Keep the journal, attempt reservation and withdrawal checks. Never resend interrupted work. Verify the installed terminal and rollback with the new complete signed package. Treat observed model outcomes as separate from formal claims. Include unsuccessful attempts with known usage in estimates.
- The user requested end-to-end completion with repeatable independent review. A second operator found a real failure while reading the same approved two-case example.

## Phase 2 — Design

- Keep all provider-specific options in the native Blackfrost adapter. The same settings drive the private offer and request. Require JSON object output with no reasoning budget requested. Recognize the length finish reason after existing refusal and tool checks. Maintain history schema and report identity. No new network, filesystem or credential capabilities.
- Files include integrations/reader/Blackfrost.swift, integrations/reader/LiveReview.swift, integrations/reader/test.py, docs/guide/reader.md, docs/planning/ROADMAP.md and README.md, changelog and planning records.
- Exercise the public installed terminal with offline previews, no allowance and an earlier saved cutoff fixture with usage. Reinspect malformed replies, refusal priority and client failure behavior. Run just check, both complete gates, then separately qualify the exact signed archive with approved fictional examples and both operators.

## Phase 3 — Implement

- The fixed reader now requests a short JSON object with reasoning effort none. The host shows that option, keeps the 512-token output cap and classifies explicit length finishes. Added real terminal checks for both previews and a saved earlier failed Session with known usage. Updated the README, operator guide and roadmap.
- The common token limit also appears in integrations/reader/Readings.swift for usage validation. Made that limit refer to the adapter constant while preserving the same history format and checks. The final signed qualification remains separate.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A length cutoff without an assistant message or with null tool fields would display a generic failure. | Medium | Classify explicit length finishes even without an answer body. Preserve policy denials and valid refusals. Verified missing, partial and null-field responses offline. |
| 2 | Data integrity | The existing usage checks keep counters on failure. The new saved failure test alone only covers display and history. | Info | Kept the history contract and added a separate manual adapter-to-terminal replay with eight simulated provider responses. The display preserved counts and the original record. |
| 3 | Security | The compact format request leaves consent, limits and fail-closed behavior intact. Tool responses still cannot produce opinions. | Info | Verified refusal priority, a denied response and an unexpected tool field. No raw provider reply or private marker was stored in the test journal. |
| 4 | Simplicity | The same cap drives requests, offer text and saved counter bounds. The display and adapter need no new runtime or network permissions. | Info | Keep the existing model, fixed role, endpoint and local status schema. No new production test entry point. |

## Phase 4 — Validate

- Ran python3 -I integrations/reader/test.py with pinned OMP 19.8.4, the local Rust reader and CLI. Replayed eight simulated completion envelopes via a temporary offline fixture publisher linked with the unchanged native adapter, then opened their saved results through omp status and readings in a real terminal. Separately checked the selected provider format using an unrelated fictional JSON object without any project input.
- Both OMP previews displayed JSON mode, the effort setting and the original cap. All three explicit cutoff shapes displayed the length reason, including one without an answer body. The same counter value on malformed content, a tool field, a refusal, a denial and a valid answer did not trigger a false cutoff. The saved 180 input and 512 output tokens showed an estimated USD 0.00084000. No requests or credential events occurred during offline replay. The format-only provider check returned a valid six-token object with zero reported reasoning tokens.
- The real OMP integration, git diff --check and the 14 fast checks passed. Run both complete gates with the isolated local database and pinned runtime. Verify the delivery receipt.
- Fast mode defers seven delivery checks. The isolated completion replay is simulated. All six real role responses, clean setup and recovery require independent qualification of the new signed product outside CI.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.14% line coverage. The transition checked the receipt.
- Updated the operator guide, project README and roadmap. Submitted AAR-080.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A second operator obtained two answers instead of six on one run. The third response used all 512 output tokens and supplied no accepted opinion. | A response can exhaust its budget without a message. Valid usage and a usable answer are independent observations. | Check the declared finish reason, preserve any valid counters on failure and retest every new signed reader with real bounded fictional replies. | PR-scorchkit-reader-json-001 |
