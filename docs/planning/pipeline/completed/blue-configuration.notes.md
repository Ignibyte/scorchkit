---
title: Compare saved deployment metadata with approved policy — notes
pipeline_id: f136b502-3b9e-440c-a8cc-e1f73503eae0
---

# Compare saved deployment metadata with approved policy — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the input compatibility and replaced-evidence checks, control guide, B08 clock policy, B09 deployment binding and managed review stop rules. Existing formal controls distinguish a declared input from proof. Reuse the managed selection, guard and current footprint. No new source of authority or general policy interpreter.
- Confirmed B10 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Add a configuration criterion to runtime/src/ledger and managed policy with a fixed bounded JSON projection, independent optional intent, explicit null for absent values and case-insensitive token normalization. Validate before projecting any data. Require current scope, freshness through the review deadline and a complete single-valued field. Mark affected questions stale on authenticated refusal after the footprint changes. Keep formal controls untouched. Extend installer/managed.py, the local kit and tests/configuration.py. Exercise CONFIG and manager CLI/MCP, wrong role, two response classes, conflicts, replay after release and policy changes, restart, age, malformed and forbidden fields, no raw values and no external traffic. Retain previous volumes and kit for rollback. No new utility, migration or provider calls.

## Phase 3 — Implement

- Added a CONFIG comparison in the existing managed ledger and constrained the launcher and MCP to the selected class and approved documents. The capture and optional intent are independently pinned, 16 KiB each, with up to 16 named fields. Strict JSON, closed tokens, receipt digests, clock and policy binding are enforced in Rust. A superseded manager show refusal names prior configuration citations as stale without accepting the old plan.
- Added installed tests/configuration.py and updated the local package to 1.3.10. Data-only handling covers five supported keys, one token per value and explicit null for absence. A duplicate folded key is ambiguous. The existing deterministic comparisons suffice, so no OPA interpreter, live capture, network operation or change to formal controls was introduced.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | All independent critics | Initial selection and rechecks used the generic 1 MiB ceiling for a 16 KiB profile. | High | Apply a per-profile primary limit in the existing shared selection path. Test exactly 16 KiB, a change after discovery and a pinned input one byte over the limit. |
| 2 | Independent integrity and correctness | A footprint without a deployment field could imply a contradictory value. | Medium | Mark missing baseline deployment, environment or build as missing_scope first. Test missing environment on an accepted deployment. |
| 3 | Independent simplification | Duplicate handling was phrased more broadly than its scope. | Low | Clarify that repeated selected keys are ambiguous. Preserve independent questions on other supported keys and test them. |
| 4 | Policy and lead | The fixed input and output vocabulary, assignment checks and separate citations fit the approved scope. | Informational | Also label CONFIG proof as supplementary metadata in the generic receipt. No formal control or arbitrary program is enabled. |

## Phase 4 — Validate

- Personally used a fresh fictional deployment deploy-1 in QA and the approved rules-1 policy. Ran `managed examine --allow configuration --question evidence --input CAPTURE --record INTENT` with the issued manager authority, request and parent. A case-variant DENY matched declared deny on success and the second input sameorigin returned intent_conflict. Both retained exact intent and capture digests. On MCP reattachment the manager brief agreed, leaving the conflict with CONFIG. After a policy update the old manager show returned plan_not_current with the original stale citation.
- Final ARM64 1.3.10 archive SHA-256 4986cfbaa51a191cf83a76f0d2a2891f98666b363d892726841cb4644b1f40e4. Verified package payloads, Rust formatting and Clippy. Installed configuration.py passed the separate class, absent, missing, repeated, incomplete, stale, incorrect and unknown scope, denied key, input size, replay, restart, role and fresh decision cases. Managed and capability suites including model-free Codex passed. Reports regression passed during development. Full distribution passed twice. A loopback fixture logged a disconnected client during the first successful OMP run. A separate complete rerun passed without that diagnostic.
- All 14 selected fast checks passed. No provider call, live HTTP comparison, service correction, native AMD64 or release claim. No OPA process was needed for these fixed rules. Run the unmodified DIFF gate.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.23% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Verified response classes, intent conflicts and rejection of superseded deployment and policy evidence using disposable projects.
- Submitted AAR-104. Close with the repository pipeline and run the full gate again after archival. The local 1.3.10 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An oversized primary file could be offered for discovery and then rejected by the service. | The generic primary file limit was reused. | Share the per-profile limit at initial selection and reread. | Test the boundary plus one at selection and after discovery. |
| 2 | A missing environment looked like a mismatch. | Null release context was compared to a supplied string. | Check baseline completeness before comparing identities. | Leave every missing deployment association unknown. |
