---
aar: AAR-120-operator-confinement
ticket: TICKET-120
pipeline: operator-confinement
status: submitted
opened: 2026-12-23
submitted: 2026-12-23
effectiveness: 4
---

# AAR-120 — Confine the engagement operator to the engine-gated red tools

## Recalled at plan

| ID or source | How it surfaced | Useful? |
|---|---|---|
| `docs/research/engagement-operator-E1-enforcement.md` | E1 enforcement spike | Yes — OMP `tool_call` hook blocks via `{block:true, reason}`; relative hook path fails open; grounds fail-closed (REQ-003) and the repeatable check (REQ-004). |
| `docs/research/engagement-operator-findings.md` | the original ground-rule-4 flag | Yes — names the gap and the three fix options this ticket implements. |
| `PR-scorchkit-record-matches-code-001` | AAR-114 | Yes — verify OMP's real tool exposure empirically; do not trust the launcher's "only red tools" comment. |
| Ground rule 4 | red intake / roadmap | Yes — only vetted engine-gated tools may act; the hard gate is the tool surface, not the prompt. |

## What happened

- Closed the ground-rule-4 gap: the autonomous operator previously launched with OMP's default
  built-ins (`bash`/`eval`/`write`/…) enabled — capability without the engine as the gate. Now the
  launcher derives the manager-delegated red tools from the engine (`confine.py` maps the engagement's
  granted capabilities to tool names), runs with `--only-mcp scorchkit-red --tools '' --no-pty` to
  strip every built-in while keeping MCP, and loads an absolute-path deny-by-default `tool_call` hook
  whose allowlist is exactly the delegated set. A fail-closed pre-flight refuses to launch unless the
  hook's load sentinel proves it loaded.
- Delegation is dynamic: a web-only engagement delegates only `web_request`; the non-delegated `recon`
  stays visible (the red server lists both) but is blocked by the hook and by the engine at call time.
- Verified offline and deterministically in `offline_review_gate` (gate:23); no live model call.

## Novel findings

- `--tools ''` (empty run-flag value) is the authoritative way to disable **all** OMP built-ins while
  keeping MCP tools; the settings/`--config` `tools: []` form is not honored by `render-system` and
  `--no-tools` wrongly also drops MCP. Captured as `PR-scorchkit-operator-tool-confinement-001`.
- OMP's real MCP tool names (`mcp__scorchkit_red_recon`, `mcp__scorchkit_red_web_request`) and the
  live tool surface are introspectable with no provider call via a `before_provider_request` hook that
  records `payload.tools` then throws — the basis of the repeatable confinement check (REQ-004).

## Failures captured

| ID | Failure | Where it surfaced |
|---|---|---|
| `BF-scorchkit-operator-preflight-mcp-lock-001` | The fail-closed pre-flight ran `omp` in the project dir, so it loaded the project's `.mcp.json` and started a second `red-mcp` that collided with the real run on the project flock (`Project busy`); the real run then had no red tools. Fixed by running the pre-flight in an empty scratch dir (the hook loads by absolute path). | First live confined run against `sk-target` (juice-operator). |

## Prevention rules captured

| ID | Rule | Why |
|---|---|---|
| `PR-scorchkit-operator-tool-confinement-001` | Confine an OMP operator with `--tools ''` + `--only-mcp <server>` + an **absolute-path** deny-by-default `tool_call` hook whose allowlist is engine-derived, and refuse to launch unless a hook load-sentinel proves the hook loaded. | `--tools` (run flag, not settings/`render-system`) is the real built-in disable; a bad `--hook` path fails **open**, so loading must be proven before any model runs. |

Every new ID must also be added to `docs/planning/knowledge/INDEX.md`.

## Effectiveness

4 — the recalled knowledge changed the approach. E1's hook findings (block via `{block:true}`,
relative `--hook` fails open) grounded the fail-closed design directly, and
`PR-scorchkit-record-matches-code-001` drove the decision to verify OMP's real tool surface
empirically rather than trust the launcher's comment — which is exactly how the `--tools ''`
mechanism and the exact MCP tool names were pinned. New empirical work was still required (the
built-in-disable form and the offline introspection pattern were not in any recalled note), so not a 5.
