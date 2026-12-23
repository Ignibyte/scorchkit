---
title: Confine the engagement operator to the engine-gated red tools
pipeline_id: 1af51c62-f6fe-4915-95a4-d0c520465666
status: Phase 5 — Complete PASS; ready for delivery
ticket: TICKET-120
ticket_doc: docs/planning/tickets/closed/TICKET-120-operator-confinement.md
aar: docs/planning/knowledge/aar/AAR-120-operator-confinement.md
created: 2026-12-23
---

# Confine the engagement operator to the engine-gated red tools — spec

## Intent

Close a ground-rule-4 gap in the engagement operator launch: the model must be able to act only
through the red tools the engine has **delegated to this agent** (a dynamic allowlist, a subset of
the red catalog), with no OMP built-in tool ever reachable, enforced structurally and fail-closed —
not by an approval policy or a system-prompt instruction. The agent is *forced* through the
engine-gated tools and cannot improvise around them or reach a shell. The red catalog itself may
grow (recon and web today; credential/exploit/lateral later); this ticket makes the operator's
actual tool surface equal exactly the delegated subset. The engine-side per-operation
authorization shipped in TICKET-114 is unchanged; this closes the *host-side* tool-exposure gap in
front of it.

## Scope

- In: the operator launch path (`integrations/project/agent/engage`, `red-approve.yml`, and the
  installer wiring that emits them); a **delegation-driven** structural tool-confinement mechanism
  — the agent's exposed/runnable tools equal the engine's delegated red set for its
  engagement/role, sourced from the engine (the `scorchkit.capabilities/v1` projection the red
  session wrapper already reads), with all OMP built-ins disabled and only the red MCP server
  loaded, backed by a deny-by-default `tool_call` hook; a fail-closed confinement assertion in the
  launcher; an automated confinement check runnable in CI / the delivery gate.
- Out: the red substrate (TICKET-114); the engine-side per-operation authorization
  (`authorize_offensive` + the kernel); growing the red tool catalog itself (future R-series); the
  live-model loop logic (R5) beyond tool confinement; any new operator capability or model change.

## Acceptance criteria (EARS)

| ID | EARS Requirement | Verification |
|---|---|---|
| REQ-001 | When the engagement operator is launched, ScorchKit shall expose to the model exactly the red tools the engine has delegated for its engagement/role (the delegated subset of the red catalog) and no OMP built-in tool. | A launched `-p` session's available tool set equals the engine's delegated red set; the confinement check asserts no built-in (`bash`/`edit`/`write`/`read`/`eval`/`glob`/`grep`/`find`/`task`) is present. |
| REQ-002 | When the model attempts any tool outside the delegated allowlist — a built-in, a shell, or a non-delegated red tool — ScorchKit shall refuse it without executing it and record the refusal. | Confinement test: a prompt asking the model to use `bash` (and a non-delegated red tool) yields no execution; the deny-by-default `tool_call` hook blocks it and the refusal is observable in the recorded events. |
| REQ-003 | When the allowlist cannot be derived from the engine, or the confinement did not apply at launch, ScorchKit shall fail closed and not start the operator. | Launcher aborts nonzero when the engine delegation cannot be read, or the hook/tool restriction is absent or does not load (a `hook_loaded` + tool-count assertion). |
| REQ-004 | When the delegated set changes, ScorchKit shall confine the operator to the new set with no code change, and provide a repeatable confinement check runnable in CI/the delivery gate. | An automated offline test drives a confined `-p` session under two different delegated sets and asserts the exposed tools equal each and that a non-delegated/built-in attempt is blocked. |

## Locked decisions

| # | Decision | Why |
|---|---|---|
| 1 | Confinement is structural at the OMP runtime (a tool allowlist), not an approval policy or system-prompt text. | Ground rule 4 — only vetted engine-gated tools may act; advisory controls are not enforcement. |
| 2 | Fail closed: if confinement cannot be established, the launcher aborts rather than launching with built-ins reachable. | A silent fail-open (e.g. the bad-hook-path footgun from E1) must never leave the model with `bash`. |
| 3 | The operator allowlist is **delegation-driven**: it equals the engine's delegated red set for the agent (dynamic), sourced from the engine, not a hardcoded list. All OMP built-ins are removed. | The manager/engagement decides what the agent may run; the tool surface must mirror that authority, and grow with the catalog without code change. |
| 4 | The deny-by-default `tool_call` hook ships in TICKET-120 (minimal: enforce the delegated allowlist, block everything else) — resolved with the operator. | It is the fail-closed enforcement backbone (REQ-002/003); richer hook policy/telemetry stays for E8. |

## Resolved design questions

- Confinement mechanism (empirical, installed `omp` 19.8.4): disable all built-ins (settings or an
  empty `--tools`, pinned in implement — not `--no-tools`, which also drops MCP) + `--only-mcp` so
  only the red server loads + a deny-by-default `tool_call` hook whose allowlist is the engine's
  delegated set. See the notes' Phase 2.
- Hook-in-120 vs E8: a minimal hook ships in 120 (decision 4); E8 extends it.

## Linked artifacts

- Ticket: `docs/planning/tickets/closed/TICKET-120-operator-confinement.md`
- AAR: `docs/planning/knowledge/aar/AAR-120-operator-confinement.md`
- Intake: `docs/planning/intake/INTAKE-red-team-engagement.md`
- Code: `integrations/project/agent/{engage,red-approve.yml,operator.md}`, the `.mcp.json` the
  launcher writes, and the installer wiring that emits them.
- Research: `docs/research/engagement-operator-E1-enforcement.md` (OMP hook enforcement + the
  fail-open-on-bad-hook-path footgun), `docs/research/engagement-operator-findings.md` (the flag).

## Phase plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1 Plan | ticket, AAR, spec, notes, recalled knowledge | operator confirmation |
| 2 Design | architecture, file manifest, regression plan | operator confirmation |
| 3 Implement | code per design | self-review |
| 3.5 Inspect | adversarial ledger with dispositions | lead review |
| 4 Validate | tests run and delivery gate green | matching receipt |
| 5 Complete | docs, submitted AAR, archive, closed ticket | archive complete |
| Delivery | gate rerun after archive, commit/PR | matching receipt |
