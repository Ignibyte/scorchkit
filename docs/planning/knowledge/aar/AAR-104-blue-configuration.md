---
aar: AAR-104-blue-configuration
ticket: TICKET-104
pipeline: blue-configuration
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-104 — Compare saved deployment metadata with approved policy

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-report-attribution-001 | B09 | Do not attribute a partial or mismatched observation to the whole deployment. |
| PR-scorchkit-runtime-evidence-link-compatibility-001 | Knowledge index | Check every relevant deployment association before comparing. |
| PR-scorchkit-review-stop-reason-001 | B04 | Keep historical stop causes and expiry distinct from current eligibility. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge index | A missing field cannot prove absence. |

## What happened

The configured comparison satisfied only the success response class. An independent redirect question stayed open. Repeated selected keys, missing fields and explicit absence produced distinct outcomes. Replacing a QA deployment or its policy preserved historical citations while preventing use of the old comparison. The test guide records the approved vocabulary and age rule.

## Novel findings

The client and service must agree on per-operation file limits during initial selection, repeated reads and discovery. Missing baseline scope is different from a contradicted baseline.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-configuration-selection-001 | The launcher could read and offer a configuration capture larger than the service permits. | B10 independent inspection and public rehearsal. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-configuration-selection-001 | Use the profile input limit for both first selection and recheck. Verify the exact limit and one byte above it through the installed client. | An advertised operation should have a usable selection. Earlier refusal also avoids an unnecessary local read. |

## Effectiveness

5 out of 5. Independent review caught the limit difference and the need to distinguish missing deployment metadata from a real mismatch.
