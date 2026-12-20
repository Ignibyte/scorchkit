---
aar: AAR-076-runner-tools
ticket: TICKET-076
pipeline: runner-tools
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-076 — Verify the Linux secret checker and the Windows fixture directory in CI

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-review-ci-001 | Ticket 074 | Check the tool version before starting dependent jobs. |
| PR-scorchkit-target-inactive-mutation-files-001 | Ticket 023 | Keep the native runner for platform behavior. |
| PR-scorchkit-release-target-header-binding-001 | Ticket 026 | Verify the selected target and artifact bytes. |

## What happened

Replaced two unavailable bootstrap scripts with a versioned executable and a pinned archive checksum. Checked the fixture directory on every platform and moved Unix-only imports into their test.

## Novel findings

The public workflow ran the workspace integration suite before encountering the separately pinned console checkout. That private source dependency remains mandatory. It prevents hosted fast-gate qualification.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | Both Linux jobs reached an obsolete installer. Windows found a platform-specific fixture warning. The Windows cross-check then identified two more Unix-only imports. | GitHub Actions run 50565497989 and a Windows GNU cross-compile |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-runner-tools-001 | Check the exact release archive and executable before relying on a hosted tool, then cross-compile all integration targets with warnings denied. | An unavailable installer or an inactive platform branch can conceal failures further into the job. |

## Effectiveness

The verified Linux executable processed a harmless fixture under emulation and the Windows targets passed Clippy. Native workflow observations remain separate from the full local checks. The console requires an authorized source environment before hosted qualification.
