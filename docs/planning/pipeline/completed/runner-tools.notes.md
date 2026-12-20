---
title: Verify the Linux secret checker and the Windows fixture directory in CI — notes
pipeline_id: 3df1c52d-aafc-4e1d-8614-87cf4fb54957
---

# Verify the Linux secret checker and the Windows fixture directory in CI — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. Check the tool version before starting dependent jobs. Keep the native runner for platform behavior. Verify the selected target and artifact bytes.
- The operator requested the release prerequisite repairs in section 08 and acceptance using actual hosted jobs. This ticket follows up the failures that became visible after ticket 074.

## Phase 2 — Design

- Replace a missing upstream bootstrap script with an exact release URL and checksum. Use the same helper for both existing jobs. Keep the all-platform directory invariant and Unix-specific permission assertions. No additional production effects.
- Files include bin/ci-tools.sh, .github/workflows/ci.yml, tests/team_service.rs and development notes, changelog and planning records.
- Reconcile the checksum and extraction, exercise a negative digest and verify the tool version. Try a Windows cross-target Clippy check, retain native CI, and rerun just check and both local delivery checks.

## Phase 3 — Implement

- Both Linux jobs require the pinned verified executable. The team test checks the actual fixture root on every platform. The synthetic adapter imports its two Unix-only readiness names where they are used. The development guide records the runner and console requirements.
- The Windows cross-target check found two more inactive imports after the first fix. The completed hosted fast run also exposed a missing private sibling checkout. It cannot be made available to untrusted public jobs. Kept the mandatory console gate intact and recorded this separate release dependency.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The Windows job compiles the directory check but does not exercise the PostgreSQL fixture. | Info | Limit Windows claims to the code actually compiled. Use the database job for the fixture. |
| 2 | Data integrity | The checksummed install preserves the archive and the tests keep the original Unix assertions. | Info | Kept the version check and separate Unix assertions. |
| 3 | Security | Public builds cannot be trusted with a private sibling checkout. | High | Preserved read-only permissions and the failing preflight. Documented the unresolved hosted console prerequisite. |
| 4 | Simplicity | Both jobs can use one install branch. | Info | Use the same version, digest and tool path. |

## Phase 4 — Validate

- Verified the public Gitleaks 8.30.1 Linux x64 archive and rejected a deliberately changed copy. Ran the extracted executable under emulation against an empty-of-secrets fixture. Ran cargo clippy --locked --workspace --all-targets --all-features --target x86_64-pc-windows-gnu -- -D warnings with isolated compiler state.
- The version matched and the harmless fixture passed. Cross-target compilation rejected two Unix-only test imports before the correction and passed afterward. The private console pin passed local preflight.
- The development run passed all 14 applicable checks. Run the receipt-producing validation before and after archive.
- The fast run omits seven delivery checks by design. Cross-compilation is separate from the hosted Windows tests and PostgreSQL fixture. The public runner still lacks the console checkout.

## Phase 5 — Complete

- The pre-archive DIFF run passed all 21 checks without skips at 64.14% line coverage. The transition checked the receipt.
- Added the verified checker and the console prerequisites to the development guide. Submitted AAR-076.
- Archive through pass complete and rerun the same gate on the archived tree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Both Linux jobs reached an obsolete installer. Windows found a platform-specific fixture warning. The Windows cross-check then identified two more Unix-only imports. | An unavailable installer or an inactive platform branch can conceal failures further into the job. | Check the exact release archive and executable before relying on a hosted tool, then cross-compile all integration targets with warnings denied. | PR-scorchkit-runner-tools-001 |
