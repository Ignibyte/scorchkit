---
title: Confine the engagement operator to the engine-gated red tools — notes
pipeline_id: 1af51c62-f6fe-4915-95a4-d0c520465666
---

# Confine the engagement operator to the engine-gated red tools — running notes

Chronological and append-only. Record decisions, evidence, dead ends, and corrections.

## Phase 1 — Plan

- Problem, grounded in code: `integrations/project/agent/engage` launches
  `omp -p --mode json --config /etc/scorchkit/red-approve.yml --append-system-prompt
  "$(cat /etc/scorchkit/operator.md)" --model "$MODEL"` with no `--tools`/`--no-tools`. OMP
  therefore loads its full default built-in toolset (`bash`, `eval`, `read`, `write`, `edit`,
  `glob`, `grep`, `find`, …) alongside the `scorchkit-red` MCP tools. `red-approve.yml` only adds
  allow-rules for the two red tools; it removes nothing. Confinement is advisory (the script
  comment + `operator.md` "Your only tools"), not structural — a ground-rule-4 gap.
- Recalled knowledge:
  - `docs/research/engagement-operator-E1-enforcement.md` (E1): OMP exposes a `tool_call` hook
    that can block a call by throwing on `{block:true, reason}` (wrong shape — `{decision:"block"}`
    — silently lets the tool run). A relative `--hook` path under `--cwd` fails **open** silently;
    the hook must be an absolute path with a `hook_loaded` assertion. Grounds REQ-003 (fail
    closed) and REQ-004 (repeatable check), and the belt-and-suspenders deny-by-default hook.
  - `docs/research/engagement-operator-findings.md`: the original ground-rule-4 flag (high,
    unfixed) and the three fix options (runtime tool allowlist; `tool_call` deny-by-default hook;
    explicit non-`yolo` approval mode). This ticket is that fix.
  - `PR-scorchkit-record-matches-code-001` (AAR-114): verify the actual runtime behavior
    empirically — do not trust the launcher's "the model only ever sees the red MCP tools"
    comment; confirm which OMP mechanism yields "red MCP tools only, zero built-ins" against the
    installed `omp` binary before locking the design.
  - Ground rule 4 (red intake / engagement-operator roadmap): models reason, but only vetted
    engine-gated tools act — no shell or arbitrary execution, ever. The hard gate is the tool
    surface, not the prompt.
- Design question deferred to Phase 2: pick the confinement mechanism (`--tools` allowlist,
  `--no-tools` + MCP, settings, or hook) by empirical test; decide whether the `tool_call` hook
  (E8 overlap) ships here or is deferred, keeping TICKET-120 to the runtime allowlist +
  fail-closed assertion if so.
- Operator confirmation: PENDING. Awaiting explicit `bash bin/pipeline.sh pass plan` before
  Phase 2 Design.

## Phase 2 — Design

- Empirical spike (installed `omp` 19.8.4, `render-system` + `--help`, no model call):
  - Default-enabled built-ins include `read, edit, write, bash, grep, glob, find, eval, task,
    wait, todo, ask, web_search, lsp, ast_edit, debug` — so today's operator genuinely has
    `bash`/`eval`/`write`. Gap confirmed, high severity.
  - `--no-tools` = "Allow only the built-in tools named in --tools; **load no MCP**, LSP,
    extensions, custom tools or memory." Unusable here: we need the red MCP server, so `--no-tools`
    is off the table.
  - `--tools=<names>` enables only the named built-ins (default absent = "tools enabled in
    settings"). `--only-mcp=<server>` loads only the named MCP server(s). `--approval-mode`
    (always-ask|always-ask-cached|write|yolo); `red-approve.yml` currently only auto-allows the
    two red tools, it disables nothing.
  - `render-system` does not accept `--tools`/`--no-tools` (top-level run flags only), so
    end-to-end confirmation of the exact built-in-disable form belongs in implement, exercised
    through the real `omp -p` run with a registration hook.
- Architecture (defense in depth, fail-closed):
  1. **Disable every built-in tool at launch** — either a settings file enabling zero built-ins
     or `--tools` restricted to an empty/minimal set (exact form pinned in implement against the
     binary). Not `--no-tools` (drops MCP).
  2. **Load only the red MCP server**: `--only-mcp=scorchkit-red`, so no other discovered server
     can widen the surface.
  3. **Deny-by-default `tool_call` hook** (E1-proven `{block:true, reason}`), loaded by ABSOLUTE
     path, whose allowlist is the **engine's delegated red set for this agent** — not a hardcoded
     pair. The launcher derives that set from the engine (the `scorchkit.capabilities/v1`
     projection the red session wrapper already reads: the operations the engagement/role
     authorizes → their `mcp__scorchkit_red_*` tool names) and passes it to the hook. The hook
     blocks every tool whose name is not in that set — built-ins, shell, and any non-delegated red
     tool alike. Enforcement backbone and the guard if (1)/(2) silently fail to apply.
  4. **Fail-closed launch assertion**: before the run, derive the delegated allowlist from the
     engine (abort if it cannot be read), then assert the hook loaded (a `hook_loaded` sentinel)
     and that the exposed tool set equals the delegated allowlist; abort nonzero otherwise. Closes
     E1's relative-hook-path fail-open footgun and the "delegation unreadable ⇒ open" case.
  5. Keep `--approval-mode` explicit and non-`yolo`; `red-approve.yml` keeps auto-allow to the two
     red tools only.
- File manifest:
  - `integrations/project/agent/engage` — add the confinement flags (`--only-mcp`, built-in
    disable), load the deny-by-default hook by absolute path, add the fail-closed assertion.
  - `integrations/project/agent/red-deny-hook.(ts|js)` (new) — the `tool_call` deny-by-default
    hook with a `hook_loaded` sentinel; reads its allowlist from the delegated set the launcher
    passes it (e.g. an env var / arg), blocks everything else.
  - `integrations/project/agent/red-approve.yml` (+ a settings file if needed) — enable zero
    built-ins; approval limited to the two red tools; non-`yolo` mode.
  - installer wiring that emits `agent/` into `/etc/scorchkit` — ship the hook + settings.
  - `integrations/project/tests/operator_confinement.(py|mjs)` (new) — offline confinement check:
    drive `omp -p` in a fixture under **two different delegated sets** and assert the surface
    equals each, that a built-in/`bash` and a non-delegated red tool are blocked, and that the
    launcher aborts fail-closed when the delegation can't be read or the hook is absent/broken. No
    live target, no real provider turn.
- Regression test plan:
  - Primary: the confinement test (REQ-001/002/004) and the fail-closed abort (REQ-003).
  - The engine authorization (TICKET-114) is untouched; its harnesses must stay green.
  - Delivery: run the confinement test in the gate; gate-23 already runs `omp` on macOS arm64, so
    the fixture can live alongside it or in the kit harness, offline and deterministic.
- Operator decisions (confirmed 2026-12-23):
  - The allowlist is **delegation-driven** — exactly the engine's delegated red set for the agent,
    dynamic, not a hardcoded pair (operator: "we only want them to run the tools delegated by the
    manager"). The red catalog may grow; the tool surface mirrors the delegation without code
    change.
  - The minimal deny-by-default `tool_call` hook ships in TICKET-120; richer policy/telemetry
    stays for E8.
- Pinned in implement: the exact built-in-disable form (settings vs empty `--tools`) and how the
  offline test avoids a real provider call (registration-time tool dump, or a stub model).
- Operator confirmation: CONFIRMED (model + proceed-to-build, 2026-12-23).

## Phase 3 — Implement

- Pinned questions, resolved empirically against omp 19.8.4 (offline, no model calls):
  - **Built-in disable form:** `--tools ''` (empty value) drops **every** built-in
    (`bash`/`eval`/`write`/`read`/`edit`/`glob`/`grep`/`task`/`web_search`/…) while keeping the
    MCP tools, when combined with `--only-mcp scorchkit-red`. Verified by capturing the exact
    `payload.tools` OMP would send at `before_provider_request`: confined surface =
    `[mcp__scorchkit_red_recon, mcp__scorchkit_red_web_request, report_issue]`. `--tools []` via a
    `--config` overlay was rejected for `render-system` and is not reflected there, so the run-flag
    form is authoritative. (`--no-tools` was unusable: it also drops MCP.)
  - **Exact MCP tool names:** `render-system` prints them as `mcp__scorchkit_red_recon` and
    `mcp__scorchkit_red_web_request` (server `scorchkit-red` → `scorchkit_red`, single `_` before the
    tool). Matches the persona; drives `confine.py`'s capability→tool map.
  - **Offline test without a provider call:** a `before_provider_request` hook that records
    `payload.tools` then throws aborts the turn before any HTTP call; the fail-closed pre-flight uses
    a bogus `--model` that errors at model resolution *after* the hook has loaded (and written its
    sentinel). Both are deterministic and offline. The test stands up a stub stdio MCP server for the
    two red tool names — no engine or network required.
  - **Hook API shape:** default-export `(api) => api.on('tool_call', …)`; block via
    `{ block: true, reason }` (a wrong shape fails open). Absolute `--hook` path (a relative one can
    fail open). Confirmed against the E1 reference hook.
- Files and behavior changed:
  - `integrations/project/agent/confine.py` (new): single source of truth mapping an engagement's
    granted capabilities (`infra-scan`→recon, `dast-scan`→web_request; `credential-use` has no
    executor) to the delegated OMP tool names. Prints the comma-separated allowlist; **exits 3 with
    no output** when nothing runnable is delegated, so the launcher fails closed.
  - `integrations/project/agent/red-confine-hook.ts` (new): deny-by-default `tool_call` hook. Allows
    only the names in `SCORCHKIT_RED_ALLOW`; blocks built-ins, shell, and non-delegated red tools. An
    empty/missing allowlist denies everything. Writes a load sentinel (so the launcher can prove it
    loaded) and appends every allow/block decision to `SCORCHKIT_CONFINE_LOG`. Pure `decide()` and
    `parseAllow()` are exported for the offline test; written in plain-JS-in-`.ts` so Bun and Node
    both load it.
  - `integrations/project/agent/engage` (changed): derives the allowlist via `confine.py` (abort 3 if
    empty); runs a fail-closed **pre-flight** that proves the hook loads (sentinel present, else abort
    4) before any model runs; launches the operator with `--only-mcp scorchkit-red --tools '' --no-pty
    --hook <abs>` and the `SCORCHKIT_*` env; records `operator-tool-decisions.jsonl`, the allowlist,
    and confinement counts into `manifest.json`.
  - `integrations/project/Agent.Dockerfile` (changed): ships `confine.py` and `red-confine-hook.ts`
    into `/etc/scorchkit`.
  - `integrations/project/agent/operator.md` (changed): one paragraph telling the operator only
    engine-delegated tools are available and not to retry a refused-as-not-delegated tool.
  - `integrations/omp/operator_confinement.ts` (new): offline test proving REQ-001 (confined surface,
    no built-ins, with a control showing `bash` present without `--tools ''`), the fail-closed sentinel
    (present for a good hook, absent for a broken `--hook`), REQ-002 (`decide()` deny-by-default and
    fail-closed), REQ-004 (derivation for web-only / both / recon-only / fail-closed), and that
    `engage` + `Agent.Dockerfile` actually wire the primitives.
  - `bin/gate.sh` (changed): runs the test in `offline_review_gate` (gate:23) and asserts its presence
    in `gate_selftest` (anti-tamper). `.github/workflows/ci.yml` (changed): runs it on the macOS job.
- Design deviations:
  - `report_issue` (an always-on OMP meta-tool) remains on the surface after `--tools ''`; it is not a
    built-in bash/write primitive and the deny hook blocks it at call time, so it carries no capability.
    Recorded rather than hidden; removing it is not available via run flags.
  - The capability→tool map lives in `confine.py` (delegation-driven but static per capability). The
    engine's per-call authorization (TICKET-114) still gates each call's effect at runtime; the hook is
    the tool-surface layer, not a replacement for engine authority.

## Phase 3.5 — Inspect ledger

| # | Critic | Finding | Severity | Disposition |
|---|---|---|---|---|
| 1 | Fail-open auditor | If `--hook` is mistyped/broken, OMP loads no hook and the surface could be open. | High | Addressed: absolute `--hook` path + pre-flight that aborts (exit 4) unless the hook's load sentinel appears. Test proves a broken `--hook` writes no sentinel. |
| 2 | Delegation auditor | The red MCP server lists both `recon` and `web_request` regardless of engagement, so a web-only engagement still *sees* `recon`. | Medium | Safe: the deny hook blocks it (`decide(recon,[web])` blocks, tested) and the engine also denies the call (TICKET-114). Residual is a visible-but-unusable tool; `operator.md` tells the model not to retry a refused tool. |
| 3 | Surface auditor | `report_issue` remains after `--tools ''`. | Low | Documented. It is an OMP meta-tool, not a bash/write primitive; the hook blocks it, so it carries no capability. Not removable via run flags. |
| 4 | Provider-call auditor | Could the pre-flight make a real model call? | Medium | No: the bogus model errors at resolution *after* the hook loads (sentinel already written); `timeout 60` bounds it; failure path is `|| true` then abort — fail-closed. |
| 5 | Test-integrity auditor | The REQ-001 introspect needs OMP to reach `before_provider_request` (a default account). | Low | If it cannot, the test asserts the capture file exists and FAILS loudly — it never silently passes. Verified locally on the pinned binary. |
| 6 | Map-drift auditor | `confine.py`'s capability→tool map is static; a new engine capability/tool would not be delegated until the map is updated. | Low | Safe-by-default: an unmapped capability delegates *nothing* (under-delegation, never over-delegation). Noted for future offensive-tool additions. |
| 7 | Redundancy auditor | `red-approve.yml` still auto-allows both red tools; is approval now the gate? | Low | No — the `tool_call` hook is the authority and vetoes execution regardless of approval (E1-verified). Approval config is now partly redundant but harmless; tightening deferred. |
| 8 | Version auditor | `--tools ''` relies on omp 19.8.4 semantics (empty = zero built-ins). | Low | Pinned: the image installs omp `v19.8.4`; the offline test re-verifies the empty-surface behavior every gate run, so a version bump that changed it would fail the gate. |

## Phase 4 — Validate

- Functional scenario (command and inputs): `node integrations/omp/operator_confinement.ts $OMP_BIN`
  against the pinned omp 19.8.4 binary — the offline test that stands up a stub red MCP server and
  drives the real launcher primitives (`confine.py`, `red-confine-hook.ts`, `engage`,
  `Agent.Dockerfile`). Derivation also checked against the lab engagements `eng-web.json`
  (`dast-scan`) and `eng-noexploit.json` (`infra-scan`,`dast-scan`).
- Expected behavior and observed result:
  - Confined surface = `[mcp__scorchkit_red_recon, mcp__scorchkit_red_web_request, report_issue]`;
    no `bash`/`eval`/`write`/`read`/`edit`/… — observed as expected. Control (no `--tools ''`) still
    exposes `bash` — observed, proving the flag is load-bearing.
  - Fail-closed: the real hook writes its load sentinel; a broken `--hook` writes none — observed, so
    the launcher's pre-flight would abort (exit 4).
  - `decide()` is deny-by-default and denies on empty/missing allowlist — observed.
  - Derivation: `eng-web`→`web_request` only; `eng-noexploit`→both; `credential-use`/empty→exit 3,
    no output — observed.
  - Wiring assertions on `engage` and `Agent.Dockerfile` — observed present.
- Gate run and receipt: `bash bin/gate.sh --diff` on Darwin arm64 with the full delivery toolchain
  (node 24, chromedriver 159, Postgres 16, OMP 19.8.4 + license). The new confinement test runs in
  `offline_review_gate` (gate:23) and is asserted present by `gate_selftest`. Receipt sealed on full
  green (see Phase 5 for the delivery re-gate after archival).
- Documented skips with reasons: none. A live end-to-end block against a VM model turn is out of scope
  for the offline gate (nondeterministic, needs a provider call) and is exercised downstream in the
  live-VM run; the offline test proves the surface, the deny logic, and the fail-closed launch.

## Phase 5 — Complete

- Docs updated: `integrations/project/agent/{confine.py,red-confine-hook.ts,engage,operator.md}`,
  `integrations/project/Agent.Dockerfile`, `integrations/omp/operator_confinement.ts`, `bin/gate.sh`,
  `.github/workflows/ci.yml`; knowledge `INDEX.md` gains `PR-scorchkit-operator-tool-confinement-001`.
- AAR submitted: `AAR-120-operator-confinement` (effectiveness 4).
- Archive: via `pass complete`. Delivery re-gate (`bash bin/gate.sh --diff`) re-run green after archival.

## Defect and lesson ledger

| # | What broke | Root cause | Fix | Prevention |
|---|---|---|---|---|
