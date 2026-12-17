---
title: Protect private handoffs and explain dated local advisory context — notes
pipeline_id: e97d7fce-2013-4a53-a232-814379d59122
---

# Protect private handoffs and explain dated local advisory context — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- No active bulletins. The existing inventory reader validates count citations and immutable source digest links. The redaction register calls for checking every durable projection. Use one normalization path before note IDs or exports and a separate read-only context view.
- The owner confirmed milestones 1–7 with privacy, dry-run retention and dated local context in 3C–3D.

## Phase 2 — Design

- Use focused modules in src/controls for privacy and advisory metadata. Route notes, history and counts through a shared redactor. Reuse the original saved case evidence and exact count citation for match binding. Keep advisory and retention outside verified state. Extend src/cli/controls/html.rs.
- Accept optional bounded retention inventories and advisory snapshots. Compare exported digests with the complete retained artifact inventory. Hold on absent activity evidence or any active or unresolved review. Use one exact package match already cited by the saved finding, a dated host-supplied source and deterministic explanations. No network or filesystem effects.
- Use the public CLI to repeat redaction, retain HTML and JSON parity, compare dry-run states, replay two snapshots and reject invalid matches. Verify previous receipts, source, case and Stop state remain intact. Run just check and both validations.

## Phase 3 — Implement

- Added a single private text filter for inventory labels, commentary, prior specialist responses, reassignment reasons and closing summaries. Added a bounded retention preview and passive local advisory comparison in src/controls, plus HTML rendering, CLI scenarios, the context.json example and docs/guide/private-review-context.md.
- Moved report assembly into a small function to keep the authoritative snapshot independent of optional annotations. Recompute only the retention session reason when the trusted adapter adds a Stop. The exact package association must already be the saved case evidence. No scanning, provider communication or deletion path.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Correctness | A new missing or expired advisory could inherit a stale priority. | high | Use only the current dated entry. Missing context stays unknown, and both prior and current values use the recorded evaluation time. |
| 2 | Security | The visible summary, inline JSON and superseded opinions could differ in what they redact. | high | Normalize bounded text before note identities and both exports. Reapply normalized input and compare the safe outputs. |
| 3 | Data integrity | A count or unrelated association could be used to annotate the wrong finding. | high | Require the exact digest of the saved association and current nonempty inventory citation. Reject replaced artifacts and altered references. |
| 4 | Simplicity | An operational cleanup process would add privileged effects to a reader. | high | Return hold reasons or manual review with deletion always unauthorized. Test before and after a terminal record and verify an unchanged directory. |

## Phase 4 — Validate

- Ran review-controls --fixture on tests/fixtures/controls/context.json with JSON and --output html, then the documented jq variants. Recomputed the bulletin digests independently. Explicit negative, listed and expired entries produced baseline, elevated and unknown priorities. A missing bulletin was unknown and a changed package was refused. The earlier view replayed exactly. Compared the original remediation, plan, coverage, workflow and session.
- The partial inventory of two of three artifacts produced active_review, incomplete_inventory and inventory_mismatch. Five Unicode, sensitive-assignment and path cases produced byte-identical safe HTML on a second pass and identical JSON records. The disposable working directory retained its one original file and exact contents. The signed synthetic terminal case only reached manual review with deletion_authorized false.
- The public integration suite and guide checks ran in the Linux worker with matching sources. The local documentation check resolved 361 references across 20 documents. just check passed all 14 fast checks with six delivery-only skips. Run the unchanged full validations on both sides of archival.

## Phase 5 — Complete

- Pre-archive just validate passed all 20 checks with 63.76% line coverage and no skips. Both copies verified the receipt against identical inputs.
- Updated the guide and changelog, submitted AAR-056 and recorded PR-scorchkit-private-handoff-001.
- Archive through the pipeline and rerun just validate against the resulting worktree.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
| 1 | A local path could appear in an otherwise valid inventory label or rationale. | The general evidence filter targets credentials and leaves ordinary filenames alone. | Add bounded path and Unicode handling to the shared review surface. | Run repeated synthetic markers through JSON, visible HTML and embedded records. |
| 2 | A missing newer catalog entry could be treated like an explicit negative. | A binary priority has no representation for absent or stale evidence. | Expose unknown with an explicit reason and no fallback. | Exercise expiration at the boundary and replay the prior packet. |
