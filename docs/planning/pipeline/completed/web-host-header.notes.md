---
title: Let the operator set the Host header and re-pin the worker — notes
pipeline_id: cf7f187e-ca6a-4f91-a92d-d4ccab9aafe2
---

# Let the operator set the Host header and re-pin the worker — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Recalled knowledge (see AAR-126): the cross-VM run showed the block is the forced Host header
  (nginx vhost), not the model; Host is a routing header the caller may set (distinct from framing),
  so the fix preserves one-request-one-ledger accountability (ground rule 4 OK); the worker is
  digest-pinned/attested, so deploy is a full worker re-pin + runtime rebuild + kit 1.3.31 release +
  lab upgrade.
- Operator confirmation: CONFIRMED (operator chose "Do the full re-pin release" when the deploy cost
  was flagged, 2026-12-24; autonomous authorization otherwise; goal "lets go 1-5" lineage).

## Phase 2 — Design

- Architecture:
  - `web.rs`: drop `host` from `reserved()`; in `request()` compute `has_host` (case-insensitive scan
    of header keys) and emit the auto `Host: host:port` only when `!has_host`. The caller's Host is
    emitted by the existing headers loop; its value is already bounded and CR/LF-free by the header
    charset check, so no injection. The TCP connect still uses `spec.host`/`spec.port` unchanged -> no
    scope escape. Add a `#[cfg(test)]` unit test for both paths + the connect-target invariant.
  - Worker re-pin: build the worker image from `integrations/defense/Dockerfile`; set
    `runtime/src/worker.id` to the new digest and `PREVIOUS_WORKER` (worker.rs) to the current
    046a914...; `PACKAGE_LIST` unchanged (final stage adds no apt packages; base kali digest pinned).
  - Release: bump `package.py` VERSION/IMAGE_VERSION to 1.3.31; `python3 package.py <out> --arch
    arm64` builds runtime (bakes new worker.id) + builder + database + worker payload + installer.
  - Lab upgrade (E9 order): stop the lab with its CURRENT launcher, relink to 1.3.31, upgrade, start.
  - Guard `web_session_capability.py`: must-reserve set becomes {content-length, connection,
    transfer-encoding}; add host to the caller-settable set beside cookie/authorization; keep the
    no-cookie-jar / no-redirect checks; update the docstring.
  - Persona: one target-agnostic line that the operator may set Host for name-routed targets.
- File manifest: `integrations/defense/src/web.rs`, `integrations/project/runtime/src/worker.id`,
  `integrations/project/runtime/src/worker.rs` (PREVIOUS_WORKER), `integrations/project/package.py`
  (version), `integrations/omp/web_session_capability.py`, `integrations/project/agent/operator.md`.
- Regression test plan: web.rs unit test (REQ-001/004); offline guard (REQ-002); delivery gate green
  with the new worker.id (REQ-003); cross-VM re-run of eng-lotline as the acceptance proof.
- Operator confirmation: CONFIRMED (full re-pin release chosen, 2026-12-24).

## Phase 3 — Implement

- Files and behavior changed:
  - `integrations/defense/src/web.rs`: `reserved()` no longer lists `host`; `build_wire()` (extracted,
    pure) uses a caller Host when present and defaults to `host:port` otherwise; the TCP connect still
    uses `spec.host`/`spec.port`. Added 4 `#[cfg(test)]` unit tests (all pass).
  - `integrations/project/runtime/src/worker.id` -> `sha256:3279aea7...` (new worker);
    `worker.rs` `PREVIOUS_WORKER` rolled to the prior `sha256:046a914...`; `PACKAGE_LIST` unchanged
    (final stage adds no apt packages; kali base digest pinned).
  - `integrations/project/package.py` VERSION/IMAGE_VERSION -> 1.3.31.
  - `integrations/omp/web_session_capability.py`: must-reserve = framing only; host now in the
    caller-settable set with cookie/authorization.
  - `integrations/project/agent/operator.md`: one target-agnostic Host line.
- Deploy: rebuilt the worker image (digest 3279...), built kit 1.3.31, installed+activated the
  release, upgraded the lab (preflight 1.3.30->1.3.31, upgrade, up - all clean; version.json shows
  1.3.31), rebuilt the agent image with the new persona.
- Design deviations: none.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Scope-escape auditor | Could a caller Host redirect the request elsewhere? | High | No - the TCP connect uses `spec.host`/`spec.port` only; a unit test asserts the Host header does not change the connection target. The engine still authorizes by target. |
| 2 | Injection auditor | Caller Host could inject CRLF/extra headers. | Medium | No - the existing header-value charset check forbids CR/LF and bounds length; Host goes through the same validation. |
| 3 | Accountability auditor | Does this grow capability without accountability? | Medium | No - still one request = one ledger entry; the guard forbids cookie-jar/redirect. Host is routing, not bundling (ground rule 4 OK). |
| 4 | Attestation auditor | Is the worker re-pin honest? | High | Yes - worker.id = the rebuilt image's real digest; PREVIOUS_WORKER rolled; PACKAGE_LIST unchanged because the final stage installs no packages. Engine accepts only these two digests. |
| 5 | Double-Host auditor | Could both an auto and a caller Host be sent? | Low | No - `has_host` suppresses the auto line; a test asserts exactly one Host line. |

## Phase 4 — Validate

- Functional scenario: `cargo test` (web.rs, 4 tests); `web_session_capability.py` + full
  `bash bin/gate.sh --diff`; lab upgrade to 1.3.31; live cross-VM re-run of eng-lotline.
- Expected vs observed: REQ-001/004 - 4 web.rs unit tests PASS (caller Host used verbatim, auto only
  when absent, exactly one Host line, connect target unchanged). REQ-002 - guard PASS (framing
  reserved; host/cookie/authorization caller-settable; no cookie jar/redirect). REQ-003 - worker
  re-pinned (3279...), PREVIOUS rolled (046a914...), delivery gate GREEN 21/21, lab live on 1.3.31.
- **Live cross-VM offensive proof: BLOCKED by a provider outage.** Two eng-lotline runs
  (20261224T135739Z, 20261224T140205Z) made 0 tool calls: the Blackfrost endpoint returned 503 on
  every attempt (10 retries, 0 tokens, 0 cost). The confinement hook loaded both times. This is an
  external outage, not a ScorchKit/model result; the fair cross-VM offensive run is deferred until the
  provider recovers (the fix is deployed and ready).
- Gate run and receipt: `GATE GREEN [diff]` 21/21; receipt sealed at delivery after archival.
- Documented skips: the live cross-VM vuln demonstration (provider 503). Everything else verified.

## Phase 4 — Validate

- Functional scenario (command and inputs):
- Expected behavior and observed result:
- Gate run and receipt:
- Documented skips with reasons:

## Phase 5 — Complete

- Docs updated: `integrations/defense/src/web.rs`, `runtime/src/worker.id`, `runtime/src/worker.rs`,
  `package.py` (1.3.31), `integrations/omp/web_session_capability.py`, `agent/operator.md`.
- AAR submitted: `AAR-126-web-host-header` (effectiveness 4; live cross-VM proof deferred on provider 503).
- Archive: via `pass complete`; delivery re-gate green afterward.
- Follow-up: run the lotline-php cross-VM offensive proof when Blackfrost is available (fix deployed).

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
