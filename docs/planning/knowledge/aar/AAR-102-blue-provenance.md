---
aar: AAR-102-blue-provenance
ticket: TICKET-102
pipeline: blue-provenance
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-102 — Verify supplied release records and license declarations

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-document-replay-001 | B07 | Keep the original measurement and computed identity on replay. |
| PR-scorchkit-build-placeholder-001 | B06 | Do not promote an empty, NONE or NOASSERTION value. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge index | Bind the exact publisher, project, artifact and footprint. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge index | Keep an unavailable trust profile open. |

## What happened

Reused the exact public verification and claim matching from B06. A signed synthetic inventory with a matching producer established a scoped release while missing license declarations stayed visible. An independently withdrawn producer, stale release, mismatched bytes or expired policy left binding unresolved. Unavailable formats stayed explicit.

## Novel findings

The embedded SPDX enum also includes standalone exception identifiers. A signature can cover an unsupported document. The issuer decision and declaration coverage must remain independent.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-spdx-exception-001 | A standalone license exception could satisfy a package declaration requirement. | B08 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-spdx-exception-001 | Review the pinned list boundary. Keep exception IDs, missing and unknown declarations out of the recognized license count. Report unavailable document coverage even when a signed digest matches. | An exception alone cannot identify a package license. String matching on the word exception misses some identifiers. |

## Effectiveness

5 out of 5. The added tests distinguish named exceptions and Linux-syscall-note, signed unsupported data and an extra unapproved document.
