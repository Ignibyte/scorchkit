---
title: Make OMP the documented host for offline review — notes
pipeline_id: 3354ae45-d538-4849-97a5-a061d3a98762
---

# Make OMP the documented host for offline review — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled the 061 migration and 062 OMP journal and worker checks. The rehearsal used an isolated simulator. No active bulletins. Keep measured results and historical evidence intact.
- Operator requested an OMP documentation rewrite, Codex build credit, the explanation of repeated blocks, commit, push and tmux handoff.

## Phase 2 — Design

- Architecture: use the README for the requested first-person project account and link to the OMP setup and observed results. Keep Rust authority, original identities and synthetic-only boundaries explicit. This follows the operator’s requested wording and choice of host.
- File manifest: README, CHANGELOG, guides, tutorials, architecture, roadmap, legacy planning context and ticket files.
- Regression test plan: check links and dated references, exercise the published live UI doctor on a clean fixture install, run just check and both validation gates.

## Phase 3 — Implement

- Updated README, guides, tutorial, architectural context, intake proposals, baseline navigation, roadmap and release history. Named OMP for the synthetic panel and retained general language for capabilities outside the extension. Verified the installed doctor and checked relative links.
- Kept dated research results, historical snapshots, archived tickets and filenames intact to preserve attribution. No runtime or policy changes in 063.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | The saved-request prompt looked like input to OMP. | medium | Show the OMP commands and label the general host prompt separately. |
| 2 | Safety | The guide did not state the simulator limit up front. | medium | Explicitly exclude live model and target requests in the opening paragraph. |
| 3 | Integrity | Two different rehearsals could appear to have the same result. | medium | Label each report and link both, retain dated measurements and historical hook source. Keep the general actor in the intake proposals and the original EARS in the corresponding closed tickets. |
| 4 | Simplification | Release notes conflated engine neutrality with host choice. | low | Name the engine contract and document OMP as the current UI. |

## Phase 4 — Validate

- Installed from integrations/omp/install.ts with the pinned OMP and current Rust build digest and ran node launch.ts with the installation pin and doctor.
- Expected six matched skills in simulation mode. Observed OMP 19.8.4, all six matches and the compiled Rust manifest. Checked local documentation targets, key headings and current host references.
- just check passed 14 fast checks. Use just validate with disposable PostgreSQL, the browser driver and OMP, and verify the receipt through the transition.
- No delivery skips requested.

## Phase 5 — Complete

- Pre-archive validation passed all 21 gates, zero skips, 63.92% line coverage. The transition verified the DIFF receipt.
- Updated the README, host guides, tutorials, planning context, release notes and knowledge register. Checked 434 local link targets and selected headings.
- Submitted AAR-063. Archive through pass complete, then rerun the DIFF gate before the requested commit and push.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | Two rehearsals could be conflated. | The README named only one result. | Identify both fixtures and outcomes separately. | PR-scorchkit-rehearsal-labels-001 |
