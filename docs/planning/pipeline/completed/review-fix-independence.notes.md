---
title: Require independent evidence for remediation decisions — notes
pipeline_id: 77300656-566f-436d-bd19-8d011fe178d8
---

# Require independent evidence for remediation decisions — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge:
- Operator confirmation:

- The 040 reader binds events to a change and the 043 verifier pins an external issuer. Reuse both. A supplied passing receipt or an author's own approval does not establish independence.
- The operator requested execution of the ordered seven offline review items. This confirms this step within the stated boundaries.

## Phase 2 — Design

- Architecture:
- File manifest:
- Regression test plan:

- Extract the existing projection adapter for reuse. Replay its unchanged case history inside an optional review-controls section. Verify a bounded chain of separate signed decisions against current case information, fresh evidence and an independent externally selected public key. Keep earlier records and stop pins intact. The trusted issuer attests both identities.
- Files include src/imported.rs and its projection adapter, src/cli/imported.rs, src/controls.rs and its session and remediation modules, tests/cli/controls.rs, fixtures and review guide.
- Exercise signed pass, same-author approval, wrong revision with a valid signature, tampered history and a superseding failure. Reopen the previous stop fixture to verify compatibility.
- The operator requested this design through the ordered plan. Preserve existing CLIs, scanner evidence and policy. No agent, database, network or tool execution in the new reader.

## Phase 3 — Implement

- Files and behavior changed:
- Design deviations:

- Reused the existing saved projection adapter and event replay for review-controls. Added independent, signed remediation history, retained the original status and carried outstanding cases into the session record.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|

| 1 | Correctness | Author approval and independent confirmation can look alike. | medium | Compare issuer-attested identities. A self-review cannot close a case. |
| 2 | Security | A fabricated report can carry a valid digest. | high | Require a separately trusted public key and signature over the scoped claim. |
| 3 | Data integrity | A stale pass might conceal a later failure. | high | Pin every decision to the prior head and current change. Reopen on failure, preserve both references. |
| 4 | Simplicity | A second import path could diverge. | low | Extract the existing adapter and reuse it for both commands. |

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

- Ran `scorchkit review-controls --fixture --issuer-key "$(cat tests/fixtures/controls/verifier.pub)" < tests/fixtures/controls/remediation.json`. Expected and observed self-review, independent confirmation and reopening, with both cases outstanding. The earlier stopped example retained its pinned snapshot. Checked through the public CLI in the isolated guest. Ran just check with 14 passes, zero failures and six fast-mode skips. Validation uses a dedicated guest Cargo cache with upstream metadata verified on every run.

## Phase 5 — Complete

- Docs updated:
- AAR submitted:
- Archive:

- Both copies of the 14e33a82eab1f4a7cd2c3054eed6378c8455fae5db94f2d40c11f79144ef1e18 pre-archive worktree passed receipt verification.
  DIFF validation passed 20 of 20 gates with 63.03% workspace line coverage.
  All 14 control review scenarios ran. Verified registry metadata and both advisory checks.
- Updated the operator guide and changelog. Submitted AAR-046 and its knowledge entry on 2026-12-16.
- Close through the repository pipeline. Revalidate the archived worktree before delivery.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A provider-closed case can require remediation after a later signed failure. | A mathematically consistent check can describe a different revision or a self-review. | Track independently attested fixes and reopen a changed decision without altering provider status. | Verify the original change and attested identities before counting a separate approval. Keep subsequent contradictory results visible. |
