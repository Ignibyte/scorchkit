---
title: Bind control evidence to approved producers and trace distinct observations — notes
pipeline_id: 2d4afb21-3dcc-47c9-8585-4c03f0ed9fc1
---

# Bind control evidence to approved producers and trace distinct observations — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. The evidence matcher verifies complete case sets and the lineage reader withdraws affected passes after replacement. Use both patterns and keep historical observations linked to their source.
- The operator requested all seven phases and linked core reference checks. The agreed 1B–1D rows require producer identity, revocation, source accounting and a signed fixture demonstration.

## Phase 2 — Design

- Extend src/controls.rs, controls/evidence.rs and a focused provenance module. Reuse notes and the existing canonical digest and signature routines. Keep display accounting outside the sealed snapshot. Bind any revocations to the snapshot.
- Expose a bounded host revocation option in scorchkit-cli and src/cli. Add an optional approved producer inventory to the plan. Reject unbound claims. Display evidence references and revocation impact in the existing HTML and JSON. Link the policy and tests to the original reports. No new filesystem or network effects.
- Extend the public review-controls suite with an ephemeral test issuer, exact plan, changed producer bytes, signature, artifact, required cases, revocations and shared evidence. Exercise the CLI on independent synthetic inputs. Run just check and both validations.

## Phase 3 — Implement

- Bound a sorted, optional set of producer measurements to control plans and signed results. Added a host-only revocation list to the CLI and snapshots. Added distinct source citations in JSON and linked HTML. Updated src/controls, src/cli, scorchkit-cli, the control guide and the foundation work log. Linked the incident and source analysis to the tests in docs/architecture/review-evidence.md.
- Kept unextended v1 signatures and snapshot identities. The initial fast run caught a repeated suffix lint. Kept the descriptive wire names with explicit Serde renames and shortened the internal fields. Added a same-plan test for moving a signed claim between two allowlisted producers. No suppressions, new execution or key enrollment.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | With more than one approved producer, moving a signature between IDs could pass a plan-only test. | high | Include the ID in the claim digest and test moving a real synthetic signature between two allowed producers. |
| 2 | Security | An input-supplied allowlist or self-declared version could mislead an operator. | high | Require a host pin on checks in measured plans. Keep authentication of producer facts, issuer selection and revocations with the host. |
| 3 | Data integrity | Changing historical checks on withdrawal would break their signatures and hide conflicts. | high | Keep checks intact, list affected IDs, withdraw only currently contributing passes and reject stale checkpoints. |
| 4 | Simplicity | A second signed summary would require another identity migration. | medium | Derive the citation index from the completed snapshot. Preserve old plan and Stop IDs when new inputs are absent. |

## Phase 4 — Validate

- Ran review-controls --fixture with plan.json narrowed to SESSION, independent Python Ed25519 key generation, canonical JSON and --expect-plan --issuer-key. The independent signer reproduced plan 0e7d47b7fb49a3aca7348e3ded760a03c6ec5b26020258071b212b47467611d7. The matching claim passed. Same-version replacement bytes and a different revision failed the pin. Wrong key, absent signature, wrong artifact, missing case or foreign plan could not verify a control.
- Replayed with --revoked-producer and the same trusted pin and key. One affected check stayed unchanged while coverage became needs_reassessment and the checkpoint revision changed. With panel.json two different roles citing one digest yielded two opinions, one cited artifact and zero verified controls. HTML showed the withdrawal. The integration suite also moves a signature between two approved identities and rejects stale Stops.
- The corrected just check passed 14 checks with the usual six delivery-only skips. The documentation check resolved 344 local references across 19 pages. Both just validate runs require matching Mac and Linux worker inputs and no skipped gates.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.51% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-053 and recorded PR-scorchkit-producer-withdrawal-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A version could not distinguish two different files. | Earlier records identified the issuer and artifact only. | Bind the authenticated producer, executable and rule measurements to the plan and signed claim. | Exercise same-version substitution and a signature moved between two approved producers. |
| 2 | Clippy rejected identical suffixes on every measurement. | Internal names duplicated the public digest suffix. | Keep compact Rust fields and explicit wire names. | Exercise canonical IDs with a second implementation. |
