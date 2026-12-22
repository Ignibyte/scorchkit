---
title: Link project questions to evidence and resume interrupted work — notes
pipeline_id: e33619e1-9aa0-4a3b-a606-94d277cf40bc
---

# Link project questions to evidence and resume interrupted work — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the exploration ledger architecture, investigation purpose and advance rules, team history and completed B03 notes. Reuse the existing inventory Review, typed citations, verified worker outcomes and release transaction lock. Require exact producer, original occurrence, policy, subject and release. Preserve missing controls without synthesizing outcomes.
- Confirmed B04 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Bind a small typed plan to the current project, revision, policy and declared component. Store a project root request and append content-addressed events with exact parents, server times and per-action IDs. Replay the accepted chain and its referenced worker occurrences. Use core Review to derive the narrow run and ledger identities. Deterministic question ordering, typed criteria and acyclic local dependencies leave unsupported controls and missing input visible. Expose operator open, show, step, pause, resume and adoption of verified local evidence. No action grants permission to the next.
- One Rust service transaction binds a fresh worker start to the chosen question and remaining budget. Derive the outcome from the same worker history. Record every accepted start against the count. Reject out-of-order, wrong release, duplicate and foreign evidence. Stop on completion, explicit pause, missing proof, no new input, count or absolute deadline. Preserve recovery for interrupted checks without repeating completed work. Defer managed principals, host adapters and role enforcement to B04A before B05.
- Files include the project runtime ledger domain and storage modules, worker and footprint access, runtime and installer dispatch, package and additive project migration, CLI acceptance, candidate operator guide, security, change log and planning records. No new external tool or network effects. Passive plan input up to 16 KiB and existing local project storage. Keep original inventory backup compatibility and rollback with the earlier kit and retained volume.
- Verify one inventory plus three missing controls, input selection and typed proof, malformed graphs, stale and concurrent requests, replays, release drift, explicit pause, deadline and count stops, a lost launcher and second-client recovery. Keep worker, footprint and host compatibility tests and both delivery gates.

## Phase 3 — Implement

- Implemented an additive review root and event history in the existing database. The Rust service checks a typed release plan, local dependencies, stable ordering and cycle rejection. Links and dispatched checks use the validated worker receipt, project, subject declaration, revision, policy, format and digest. The original inventory Review now has a shared helper to reproduce the run and ledger identities.
- The review CLI opens, reads, pauses, resumes, links previously collected evidence and runs one permitted inventory step. The worker begins and reserves one review attempt atomically under the footprint lock. Its final commit checks the same review, pending request, deadline and release. Reconciliation uses durable outcomes including failure and interruption. No new executable or network effect. The 1.3.3 ARM64 build is private.
- Limited the initial question vocabulary to inventory counts and explicit tenant, session and audit control gaps. Only B03 validated local inventory checks can close a count. The existing investigation purpose and ledger schemas are unchanged. The view derives stop reasons from stored state and server time. The additive migration leaves prior rows and snapshots intact.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A deadline reached after a stop could hide the original reason. | medium | Preserve earlier terminal causes and expose expiration separately. Check a no-work review after expiry and an in-flight operation completed too late. |
| 2 | Policy and correctness | A standalone worker receipt does not establish which component supplied the bytes. | medium | Explicitly scope proof to the selected bytes and label the component association declared. Exercise two components with identical input. |
| 3 | Integrity | Only fresh worker completions pinned the exact receipt digest. | medium | Pin and replay-validate the full linked receipt, including its position. Preserve retries on the original request. |
| 4 | Integrity | The frontier did not reflect worker or application storage ceilings. | high | Check both project counts when deriving ready work. Keep independent links separate. Exercise a disposable project at the 512-observation ceiling. |
| 5 | Correctness | Transient worker failure prevented adoption of later evidence. | medium | Prevent automatic redispatch but allow a separately verified local receipt while the parent, policy, dependencies and time allow. Preserve the failed attempt. |
| 6 | Integrity | Reopening trusted only the saved plan’s subject and policy, and the stored start time lacked an overflow check. | medium | Resolve the exact historical snapshot at readback, validate the subject, policy and checked time arithmetic. |
| 7 | Simplification | Counting and release projection should share review transitions. | review | Extract one verified count helper. Use the same worker receipt and history validators, plus a bounded review ID list for a fresh host. |

## Phase 4 — Validate

- Rebuilt the corrected ARM64 kit 1.3.3 with `python3 -IB integrations/project/package.py "$WORK/kit97b" --arch arm64`. SHA-256 0ebca6f4f72d86b9e4999dd27f333a5179065529d7e15ec546c09d079409322f. Verified all payload checksums, Rust formatting and core and runtime Clippy.
- Personal trial in Launch with accepted release blue, web, rules-1 and a 2-attempt release goal. Selected the example inventory by digest and included tenant, session and audit criteria. Ran `scorchkit-project review open .local/plan.json --request-id "$review"` and `review step --review "$review" --parent "$identity" --question inventory --request-id "$request" --input modules/custom/example-report/fixtures/inventory.json --format cyclone_dx --allow inventory_scan`. The opening view listed only inventory as ready, four unanswered questions and two attempts remaining. The answer measured two packages at e762b537b7eb. The view showed selected_bytes, declared association, no_new_work, one remaining call and three distinct missing controls. Retry replayed the receipt. A different request with the stale parent failed, while `review show` retained the same start and settle history. `history` held one observation. Cleaned only this trial's services and volume.
- `python3 -Bu integrations/project/tests/ledger.py "$kit"` passed all eight groups after correcting the fixture's service project ID. Checked bad dependencies, unknown scope, grant enforcement, fresh and repeated requests, simultaneous clients, a live count, retained evidence, declarations for two subjects, deadline crossed during commit, explicit pause, interruption, restart, fresh receipt after failure and stale release. Used valid copies of a real row to fill only the fixture to 512 records. The frontier then withheld new calls.
- `worker.py`, `capabilities.py` and `footprint.py` passed on the same kit, with native Codex app server, the original offline worker and installed 1.2 CLI. The full distribution rehearsal passed using the private ARM64 candidate, both simulated providers with native OMP, all six original reviewer roles, two independent projects, report compilation and limits, recovery, rollback and cleanup. A loopback server logged BrokenPipeError while returning an HTTP error during the unrelated-folder scenario. That scenario reported PASS. Repeated the same native OMP interaction in a separate home. It passed again without a server diagnostic.
- Both development checks passed all 14 fast gates, including the rerun after the fixture correction. Native ARM64 and fictional projects only. No live provider, private pilot, publication or other architecture claim.

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.22% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Verified four questions, one matching proof, three open controls and interrupted work on the ARM64 kit.
- Submitted AAR-097. Close with the repository pipeline and run the full gate again after archival. The local 1.3.3 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Earlier reasons disappeared on expiry | Time took precedence on every read | Expose expiration independently and preserve earlier reasons | Compare the blocked view after the deadline and test a late result |
| 2 | Replacing a linked receipt could change the projection | The link used only an ID | Retain and compare the full receipt digest | Require immutable source and occurrence for both acquisition paths |
| 3 | The new late-result fixture lacked its service project ID | Local setup held the ID only in a function variable | Bind the actual disposable ID on the test project before its direct request | Repeat the entire public suite |
