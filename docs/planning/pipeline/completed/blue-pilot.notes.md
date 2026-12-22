---
title: Verify an approved UCSOS pilot and record rollout decisions — notes
pipeline_id: 3ad46667-a778-4bed-b6bf-9d7f74845aea
---

# Verify an approved UCSOS pilot and record rollout decisions — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Doctor and status showed no active pipeline before creation. The prior post-archive receipt matched. Read the private baseline and control guides, release trust procedure, current authorization policy, offline control reader, signed repair scope, B17 acceptance and host readiness evidence. The existing reader verifies the issuer, plan and correction history. Reuse it behind a separate passive input boundary with aggregate output. Exercise both approval states with synthetic data and leave the real pilot pending.
- Confirmed B18 under the operator’s explicit overnight decision delegation. Carry all 4 acceptance cases forward. Limit execution to fictional projects, disposable storage and approved local tooling. No provider turn, deployment or publication.

## Phase 2 — Design

- Design confirmed under the same delegation. Add the offline argument type in crates/scorchkit-cli, dispatch through src/cli without loading workspace configuration, and implement the pure report policy under src/pilot using the established Rust controls and issuer readers. Verify a time-limited owner signature over the selected set before any stdin read, check a bounded typed packet and anchored evidence records, and emit a bounded private JSON projection with separate scope, residual gaps, post-change status, audit and rollout holds. A second owner signature can acknowledge the exact report without granting action. Use only invented reviewer and owner keys in public CLI integration tests under tests/cli. Test unread input on incomplete approval, stale or changed evidence, missing and matched scoped repairs, signed replay, altered approval and redaction. Provide a private handoff procedure and separate readiness decision. No online actions, credentials, new persistence or modifications to the tested project archive. Rollback is the prior operator CLI. The actual product pilot remains held under REQ-001.

## Phase 3 — Implement

- Added the operator CLI argument structure, early dispatch, bounded stdin handler and Rust pilot policy. Incomplete approval returns a pending JSON handoff. A current signed scope binds the mode and exact raw packet. Replayed controls, check ownership and optional independent scoped retests retain original and effective coverage. The separate report acknowledgment cannot change the release, grant action or count a fictional rehearsal as a private review.
- Added public integration scenarios under the existing repair fixture to reuse the issuer and replay helpers. Tested unread stdin, replay, changed scope, withdrawals, gaps, independent repair, contradiction and limits. All five targeted checks passed. Clippy passed after adjusting redundant module visibility and rustfmt reordered module declarations.
- No design deviation. The operator CLI remains separate from the immutable 1.3.16 kit. The owner, original private evidence, genuine change and rollout authorization remain absent.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Policy and security | A blocking pipe read could wait past the owner's deadline. | High | Fixed. Use the existing rustix dependency with its event feature for bounded Unix pipe readiness, enforce expiry before every bounded chunk and after review, and restrict other input to regular files. The partial pipe stayed open in the passing deadline test. |
| 2 | Policy and security | Input refusals and denials after a read were indistinguishable. A fixture nested inside a signed private envelope lacked a direct negative case. | Medium | Added redacted audit fields on errors and verified input position, failure output and independent mode enforcement. |
| 3 | Correctness and integrity | No supplied case history inherited the session's zero count. Policy exclusions lost their reason. | Medium | Project the nullable saved count, separate exclusions with reasons, and test both. |
| 4 | Integrity and correctness | The history head alone could identify a different case. | Medium | Show ordered signed receipt IDs by opaque part for the selected case and scope. Test a different final case and a failure followed by a later pass. Preserve the complete head separately. |
| 5 | Correctness and simplification | A finished subset could imply there was no next step in the whole pilot. | Medium | Label the declared workflow and expose the separate owner checklist. Reuse the existing control and repair decisions unchanged. |
| 6 | Lead | A historical check pass could obscure current producer withdrawal. A fractional timestamp could fall after the evidence cut. | Medium | Show original and current coverage with ownership and affected checks. Compare full timestamps. The withdrawn producer fixture retains its historical check and loses the established pass. |

## Phase 4 — Validate

- Ran `cargo test --locked --test cli pilot -- --nocapture` after the inspection fixes. Seven public CLI tests passed, including a partial open pipe held through expiry, nested mode mismatch, withdrawal, a missing collection, an unrelated later case, partial and independent confirmations and a later contradiction. Clippy with warnings denied and the formatting check passed.
- Built the operator binary with `cargo build --locked --bin scorchkit`. Personally exercised `scorchkit review-pilot --config /absent-pilot-config` with a 21-byte fictional sentinel on stdin, then `review-pilot --fixture --owner-key KEY --expect-set DIGEST --until EXPIRY --approve-scope SIGNATURE` with the original cases.json bytes and issuer.pub, and again with `--confirm-report SIGNATURE`. Generated a temporary Ed25519 key independently using Node, signed the exact packet including its newline and signed the returned report ID separately. No owner key or private packet was retained in source.
- Expected no input until approval, stable identity on replay and no action on acknowledgment. Observed 21 unread bytes in the pending case, all bytes unread on expiry, a denial after changing the packet by one space, byte-identical replay, four verified issuer citations, three established controls, one SESSION failure, a null case count, unresolved verification and the same report ID after acknowledgment. The fictional label and all three rollout holds remained. Saved the unmodified no-approval JSON outside the checkout. SHA-256 `c98fd44cf7fc0a9144f4983c0c1c46fc5b1e77bdf28d2b55b1be1cad0ae66778`.
- `just check` passed all 14 fast checks. Its seven delivery-only checks run under `just validate`. The earlier 18 ticket records match 87 requirements and their successful gate logs. All twelve files in the unpublished local archive matched the original B17 rehearsal tree.
- The product review is pending under REQ-001. No exact UCSOS evidence set, private owner pin or permission was supplied. No actual change, live provider, native AMD64 claim or rollout was exercised. [Handoff and remaining decisions](../../../guide/pilot-readiness.md).

## Phase 5 — Complete

- The unmodified DIFF gate passed 21 checks without skips, including 64.36% workspace line coverage. The pipeline verified the receipt on the validation transition.
- Updated the candidate guide, change log, policy, roadmap, baseline and knowledge register. Completed B18 readiness with a pending private handoff and separate holds on local deployment, live management and distribution. No actual UCSOS assessment was authorized or performed.
- Submitted AAR-112. Close with the repository pipeline and run the full gate again after archival. The local 1.3.16 kit remains unpublished.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | An idle stream could wait longer than the approval. | Only the initial and final timestamps were checked. | Poll before reads and recheck on each bounded read. | Hold a partial input open until the grant expires. |
| 2 | Missing history appeared complete. | An aggregate session count defaults to zero. | Use the original optional history and separate owner questions. | Test absent data and a satisfied subset with an explicit exclusion. |
| 3 | A global checkpoint could be read as the proof for a single case. | The first projection carried no per-part citations. | Bind opaque outcomes to the existing signed receipt IDs. | Append a different case and compare the selected citations before and after. |
| 4 | The first expanded exclusion fixture indexed a nonexistent second item. | The helper starts with just SESSION. | Append the additional control before signing the new plan. | Rerun the full public pilot suite with explicit row assertions. |
