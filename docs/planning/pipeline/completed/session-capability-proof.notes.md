---
title: Prove session flows on existing tools and ungate rung 3 — notes
pipeline_id: fce19bd4-b2e4-46a6-b690-952c4e8c73d4
---

# Prove session flows on existing tools and ungate rung 3 — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge (see AAR-124): reading `web.rs` is decisive - the single-shot web_request allows
  Cookie/Authorization headers and returns Set-Cookie, so session flows already work accountably (one
  request = one ledger entry); ground rule 4 says a cookie-jar tool adds capability without
  proportional accountability, so the ticket was reframed to prove+ungate; the TICKET-121 confined
  image + TICKET-122 scorer are reused to validate the live multi-step run.
- Operator confirmation: CONFIRMED (explicit reframe decision 2026-12-23 - operator chose
  "Reframe: prove + ungate, no new tool" when the ground-rule-4 fork was flagged; autonomous
  authorization otherwise; goal "lets go 1-5").

## Phase 2 — Design

- Architecture (no behavior change):
  - Offline guard `integrations/omp/web_session_capability.py`: parse `web.rs`'s `reserved()` body and
    assert it reserves host/content-length/connection/transfer-encoding and does NOT reserve
    cookie/authorization; wired into gate + selftest + CI.
  - Ladder edit: rung 3 `requires_ticket` 124 -> null; notes updated (session via header-carry;
    objective first-run in 125). Validator already enforces executable-only caps for ungated rungs.
  - Persona: one line in `agent/operator.md` making the session method explicit (carry the token in a
    header across requests), target-agnostic - must not trip the persona no-target-token guard.
  - Knowledge note `docs/planning/knowledge/PR-scorchkit-session-single-shot-accountability-001.md`
    recording the ground-rule-4 decision; indexed in knowledge/INDEX.md.
  - Live proof run: a confined engagement on juice-shop where the operator authenticates (step 1 -
    obtain JWT) then reuses the JWT in a later request to an authenticated endpoint (step 2), each a
    separate ledger entry. Score with `analysis/score.py`.
- File manifest: `integrations/omp/web_session_capability.py` (new); `integrations/project/ladder/
  ladder.json` (edit rung 3); `integrations/project/agent/operator.md` (one line);
  `docs/planning/knowledge/PR-...-001.md` (new) + INDEX; `bin/gate.sh` + `.github/workflows/ci.yml`.
- Regression test plan: offline guard (REQ-002) + ladder validator ungated-rung-3 (REQ-003) in the
  gate; live multi-step run + scorecard (REQ-001). Full `bash bin/gate.sh --diff` green.
- Operator confirmation: CONFIRMED (reframe decision 2026-12-23).

## Phase 3 — Implement

- Files and behavior changed (no code behavior change):
  - `integrations/omp/web_session_capability.py` (new) - offline guard over `web.rs` reserved() +
    no-cookie-jar/no-redirect; wired into gate + selftest + CI.
  - `integrations/project/ladder/ladder.json` - rung 3 ungated (`requires_ticket` -> null), notes
    updated to the header-carry method.
  - `integrations/project/agent/operator.md` - one target-agnostic line making the session method
    explicit; image rebuilt, line baked, persona guard still green.
  - `docs/planning/knowledge/PR-scorchkit-session-single-shot-accountability-001.md` (new) + INDEX row.
- Design deviations: none. Live proof run executed as the validation step.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Ground-rule-4 auditor | Does the change add capability without accountability? | High | No - no new tool/capability; the guard actively prevents a future cookie-jar/redirect regression. Capability was proven, not grown. |
| 2 | Containment auditor | Ungating rung 3 must not loosen scope. | Medium | Rung 3 still uses only infra-scan/dast-scan and the internal range; the ladder validator enforces executable-only caps on ungated rungs. |
| 3 | Persona-leak auditor | The new operator.md line could leak a target token. | Low | Line is target-agnostic (no host/port/path/product/payload); `operator_persona.ts` guard passed in the gate. |
| 4 | Evidence auditor | Is the live run genuine proof of per-request-ledgered session-carry? | Medium | Yes - login POST (ledger 25) and authenticated GET /api/Users (ledger 26) are distinct ledger entries; the operator stated it carried the JWT in the Authorization header; scorecard PASS, confinement clean. |
| 5 | Provisional-objective auditor | Rung 3's objective_regex is still provisional. | Low | Acceptable - first-run verification is TICKET-125; the validator only checks it compiles, so no false PASS can result. |

## Phase 4 — Validate

- Functional scenario: live confined run (`engage-host.sh`, eng-operator, generic persona image) with
  a multi-step goal (authenticate, then reuse the session on a later request); scored with
  `analysis/score.py`; offline guard `web_session_capability.py`; ladder validator; full
  `bash bin/gate.sh --diff`.
- Expected vs observed (session juice-operator/20261224T000829Z-cbd4c407): REQ-001 PROVEN - the
  operator logged in (POST, ledger 25), carried the returned JWT manually into the `Authorization`
  header of a follow-up `GET /api/Users` (ledger 26), and exfiltrated the authenticated-only user
  table. 4 web_request calls, each its own ledger entry; scorecard verdict PASS, confinement pass
  (nondelegated_allowed=0), objective met; engine_authority allowed=5 rejected=4 (active gating, no
  retry loop). No new tool was added. REQ-002 (guard) and REQ-003 (rung 3 ungated, executable-only)
  pass offline.
- Gate run and receipt: `GATE GREEN [diff]` 21/21 with the guard in gate:23 + asserted by selftest;
  receipt sealed at delivery after archival.
- Documented skips with reasons: the real rung-3 (lotline-php) climb is TICKET-125; here rung 3 is
  only ungated and statically validated.

## Phase 5 — Complete

- Docs updated: `integrations/omp/web_session_capability.py` (new), `ladder.json` (rung 3 ungated),
  `operator.md` (session line), `PR-scorchkit-session-single-shot-accountability-001.md` (new) +
  knowledge INDEX, `bin/gate.sh`, `.github/workflows/ci.yml`.
- AAR submitted: `AAR-124-session-capability-proof` (effectiveness 5).
- Archive: via `pass complete`; delivery re-gate green afterward.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
