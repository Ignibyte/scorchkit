---
title: Reconcile packaged and repository skills against reviewed transports and host evidence — notes
pipeline_id: 2a5d21c2-7d11-4221-9e84-063663564a0e
---

# Reconcile packaged and repository skills against reviewed transports and host evidence — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. The router filters a larger historical list down to 22 published general operations. Dedicated review publishes only two on its own session. The package contract still enforces older semantic mapping and focused-stop behavior. Preserve those checks while adding restrictions on executable steps. Use the existing host checkpoint store unchanged.
- The user approved the full seven-step roadmap including a second host, client and transport checks, linked OWASP vocabulary, role skills, and trusted local Stop rehearsal.

## Phase 2 — Design

- Add an MCP-feature CLI preflight in scorchkit-cli and src/cli, using the existing tool contract and role skill bytes. Keep vendor-specific file names and the release manifest in the host adapter. Use the same bytes as panel assignments. Update packaged guidance and the contract without a new scanner or filesystem reader.
- Add review-host --manifest and --expect-manifest, strict digest-only file observations, exact per-transport tool list comparison and ordered proposed step outcomes. Preserve repository skill identities. Align plugin descriptions, prompts, six workflows and bin/codex-plugin-contract.sh. Link guide, architecture, roadmap and measured fresh-host results. No new runtime effects.
- Exercise review-host via CLI, use actual local MCP discovery and a benign catalog read, run contract self-tests and Codex skill validation, compare mutated and clean fixtures, repeat a synthetic assignment and trusted Stop after process restart. Run just check and both validations.

## Phase 3 — Implement

- Added an MCP-feature review-host release manifest and bounded inventory comparison. It consumes only stdin, never dispatches steps and keeps package discovery separate from role authority. Added five CLI scenarios and checks against actual general and dedicated MCP services.
- Updated the six packaged workflows, operator prompts and local plugin version. Preserved the contract's semantic mapping and focused-scope checks. Added negative self-tests and exact integration coverage for all numbered operations. Updated the manager's reassignment guidance.
- The isolated forward review found ambiguous job identity, incomplete saved-run inputs and a follow-up with a changed revision. Clarified those stops before finalizing the manifest. Kept the existing trusted hooks unchanged. Added an operator walkthrough, a boundary table linked to the pinned OWASP publication and local release evidence.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The conditional Daybreak readers were only named indirectly and one workflow could conflate a job with a newer scan. | medium | Named both exact read-only operations, checked the host set independently and bound the job comparison to the same scan. Preserved the unavailable launch boundary. |
| 2 | Security | The example could import modules from the directory being checked. Instructions overstated enforcement for migrations and job ownership. | high | Used an isolated interpreter, bounded traversal and fail-fast shell. Required independent job permission, the active engagement grant for cancellation and separate migration approval. |
| 3 | Data integrity | Reproduced positional JSON rows bypassing the named wire format. Prose approvals and incomplete lists must never confer access. | high | Added shape validation alongside the duplicate-aware typed parser and six public scenarios. Verified stale pins, unsupported labels and positional fields fail without a report. |
| 4 | Simplicity | The operation tests risked comparing the manifest against itself. Three legacy restrictions repeat the common prohibition. | low | Use published classes directly and inspect actual skill texts. Keep existing negative role restrictions under the unchanged gate and add a common check for stale names. Use no provider calls or host file reads in the new CLI. |

## Phase 4 — Validate

- Ran review-host --manifest on independent Mac and Linux builds. Manifest bdf42652e83b4726c5a10945282935663fae6777eee551710224f984a67a5759 matched 23 observed files. Ran both guide examples, confirmed the SESSION mapping and a fresh general tools/list with 22 names, then completed an actual list_modules read on each local server. No scan was dispatched.
- Both hosts rejected plan_scan, review_step on general stdio, an unknown name, a wrong-role request and an unapproved local change. The general router itself refused the first three names. Removed and changed one private copy of the SESSION skill. Restoring it reproduced assignment 55b5f47faa6b955f229218b5f7d64b530cd7422ae1703e5e13f5b0e12444ec97. A wrong manifest and positional step both failed with no report.
- Ran review-controls --fixture on tests/fixtures/controls/panel.json with --expect-plan and --arm-session for a real ephemeral read-only Mac session explicitly requesting daybreak_blue. With no specialist responses the trusted callback returned ended_with_gaps. Two --resume-session invocations and Linux inline replay retained checkpoint 4de884dca8998f8c161b2afa7a97aad9f66a1abf006e8d56f2da22ebc27688b7. The complete inline decisions matched. Linux consumed the notice, not a claim of hook installation there.
- All 14 quick skill checks passed, as did the plugin contract selftest, shellcheck, 398 local references across 23 documents, the six focused integration scenarios, all-feature Clippy and just check (14 passed with six full-only skips). Both full gates must still run.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.89% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-057 and recorded PR-scorchkit-host-release-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A role could ask the host for conditional Daybreak reads that were absent from preflight. | The workflow described those reads in prose alone. | Name the two exact readers and include them in the host map. | Compare the declared read-only operation set with the skill and refuse a launch request. |
| 2 | Positional records passed the initial object contract. | Serde supports several wire forms for named structs. | Check JSON object shape alongside the typed parser and reject duplicate keys. | Keep negative CLI examples for the document, files, steps, catalogs and transport. |
| 3 | The job guidance implied per-record ownership checks and the plugin guide overstated database enforcement. | Discovery, target grants and storage access were conflated. | Require independent checks for the requested job and explicit database changes. | Review operator language against real service boundaries, including branches that bypass engagement policy. |
