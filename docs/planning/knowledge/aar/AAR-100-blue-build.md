---
aar: AAR-100-blue-build
ticket: TICKET-100
pipeline: blue-build
status: submitted
opened: 2026-12-22
submitted: 2026-12-22
effectiveness: 5
---

# AAR-100 — Explain package metadata gaps and verify build identity

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| PR-scorchkit-managed-occurrence-001 | B04A | Keep private analyses out of public measurements. |
| PR-scorchkit-manager-handoff-001 | B05 | Use actual role and selected question for the next action. |
| PR-scorchkit-review-evidence-ownership-001 | Knowledge index | Bind the exact inventory, approved release, source revision and producer. |
| PR-scorchkit-explicit-negative-coverage-001 | Knowledge index | Field presence and unsigned workspace metadata grant no issuer assurance. |

## What happened

Reused the installed measurement rules and the saved control reader’s Ed25519 verifier. Both the statement-free and signed cases retained 589 fields. Matching workspace entries explained 17 local exceptions. Only the independently signed, scope-matched record established the build binding. A contradiction with the accepted inventory stayed open.

## Novel findings

Equal placeholder versions are still absent. An independent signature establishes a claim about its subject and cannot repair missing metadata or erase an existing contradictory observation.

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| BF-scorchkit-build-placeholder-001 | Equal version placeholders in two files could appear to resolve an exception. | B06 independent inspections. |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| PR-scorchkit-build-placeholder-001 | Check the original reader’s field-presence rules before matching names or versions. Retain separate counts for absent versions, unexplained fingerprints and signed binding. | An absent version is not a unique local identity. |

## Effectiveness

5 out of 5. Independent review separated comparison errors from the original field counts and added a regression for signed inventory that conflicts with the release.
