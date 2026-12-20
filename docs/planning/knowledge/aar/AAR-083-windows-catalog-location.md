---
aar: AAR-083-windows-catalog-location
ticket: TICKET-083
pipeline: windows-catalog-location
status: submitted
opened: 2026-12-19
submitted: 2026-12-19
effectiveness: 5
---

# AAR-083 — Resolve the complete authorized Windows catalog location on recheck

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-portable-approval-checks-001 | Ticket 082 | Verify the already approved file through the original configuration and reject identical bytes under another parent. |
| PR-scorchkit-windows-local-state-001 | Ticket 081 | Treat the native job as runtime evidence and the cross-build as a compiler check. |
| PR-scorchkit-isolated-runtime-scope-fixture-001 | Ticket 017 | Test canonical paths derived from the actual filesystem and protect explicit scope. |

## What happened

Replaced a lexical drive comparison with a bounded lookup in the original configuration. Validate configuration before lookup, require matching filename and drive letter, authorize both locations and compare the canonical file. Verify the configured file normally and require the recorded path to match.

## Novel findings

The previous native job passed the CLI and thirty-six other executables. The remaining failures showed that ignoring a drive prefix alone was insufficient. A side-by-side catalog test now verifies the consequence directly.

## Failures captured

| ID | Failure or risk | Where it surfaced |
|---|---|---|
| 1 | The native job still reported that the catalog was not explicitly configured after the drive-prefix adjustment. | GitHub Actions 50582168915 for d73a281 |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-windows-catalog-location-001 | Recheck existing approvals against the complete authorized file location. Prove a same-name, same-content neighbor cannot conceal a revocation or change saved history. | Canonicalization may affect more than the prefix. The correct identity remains the verified file at its approved location. |

## Effectiveness

The two deterministic denial cases preserved the exact history. Public integration and Windows cross-compilation covered the additional path validation. Check native runtime separately on push.
