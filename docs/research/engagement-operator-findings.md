# Engagement-operator findings (E-series groundwork)

Working notes produced while picking up the E1–E10 roadmap. Research/spike output,
not pipeline artifacts. Two items: a **ground-rule-4 gap in the current operator launch**
(flagged, not yet fixed — fixing it is kit code and the pipeline is held by TICKET-114), and
the **E2 case-file design** grounded in the real observability layout.

---

## FLAG — the operator container does not confine the model to the red tools (ground rule #4)

**Severity: high. Status: flagged, unfixed.** This is a pre-existing gap in the "proven"
single-operator path, surfaced while grounding E2 in a real run.

### What the invariant says

Ground rule #4: "Models reason; only vetted tools act … it can only *affect* a target
through the sanctioned, engine-gated tool set. **No shell, no arbitrary script execution,
ever.**" The `engage` launcher's own header echoes it: "The engine stays the authority; the
model only ever sees the red MCP tools."

### What actually happens

`integrations/project/agent/engage` launches the operator as:

```sh
omp -p --mode json \
  --config /etc/scorchkit/red-approve.yml \
  --append-system-prompt "$(cat /etc/scorchkit/operator.md)" \
  --model "$MODEL"
```

- **No `--tools` and no `--no-tools`.** OMP therefore starts with its *full default built-in
  toolset* enabled — `bash`, `eval`, `read`, `write`, `edit`, `glob`, `grep`, `find`, … —
  in addition to the `scorchkit-red` MCP tools wired via `.mcp.json`.
- **`red-approve.yml` only adds allow-rules**, it does not remove tools:
  ```yaml
  tools: { approval: { mcp__scorchkit_red_recon: allow, mcp__scorchkit_red_web_request: allow } }
  ```
  It auto-approves the two red tools; every other built-in simply falls back to
  "requires approval."

### Evidence from the proven run

In `ScorchKit-Lab/.scorchkit/observability/juice-operator/20261223T022637Z-d192c7b9/agent-events.jsonl`
the operator issued general-purpose tool calls, not just the red tools:

- `bash` — `mcp__scorchkit_red_recon 3000 --fingerprint` and the web_request (it shelled out
  to drive the red CLIs),
- `bash` — `jq -r … local://0.log`, `python3 -c 'print(len("eyJ…"))'`,
- `eval` — a Python snippet to decode the JWT.

The `jq` / `python3` / `eval` calls returned
`Tool "bash"/"eval" requires approval but no interactive UI available` — i.e. arbitrary
shell and code execution was **attempted** and was blocked *only* because `-p` mode fails
closed on approval with no UI. It was not blocked by a tool grant and not by the engine.

### Why this matters

The containment of arbitrary execution here is an **accident of headless mode**, not an
enforced boundary. It breaks the moment any of these is true: an interactive UI is attached;
`tools.approvalMode: yolo` is set; or `red-approve.yml` grows a broader allow. The red
*effects* on the target are genuinely engine-gated and ledgered (good — `authorized:true`
plus ledger ordinals 15–16), but ground rule #4's "no shell, ever" is not actually enforced
at the tool layer. The persona front-matter (`sk-operator.md: tools: [recon, web_request]`)
is not a hard allowlist on this launch path — `engage` doesn't launch that agent; it appends
`operator.md` as a system prompt to the default agent.

### The fix (this is the E1 outcome applied)

Make "only vetted tools act" a tool-layer boundary, not an approval-mode side effect:

1. **Restrict the toolset at launch.** Pass an explicit allowlist so the built-ins never
   load for the operator. `--no-tools` alone is wrong (it also drops MCP); the correct shape
   is to enable only the red MCP tools and no built-ins. Verify empirically which of
   `--tools`/`--no-tools`/settings yields "red MCP tools only, zero built-ins."
2. **Belt and suspenders: an E8 `tool_call` hook** that returns `{ block: true, reason }` for
   any tool name not in `{ mcp__scorchkit_red_recon, mcp__scorchkit_red_web_request }`
   (mechanism proven in `engagement-operator-E1-enforcement.md`). This also catches the
   fail-open-on-bad-hook-path footgun if the hook is loaded with an absolute path and a
   `hook_loaded` assertion.
3. Set `tools.approvalMode` explicitly (never `yolo`) and treat `red-approve.yml` as
   allow-list-only over an already-empty built-in set.

The engine remains the authority regardless; this closes the *tool-layer* hole so the model
cannot even reach for a shell.

---

## E2 — engagement case file (design, grounded in the real layout)

**Goal (roadmap E2).** At the start of every loop turn, give the operator a compact "what we
know / what we tried / what worked / what was refused" so it does not re-try denied or
already-done actions. Reconstructable from on-disk state alone; reuse the existing
observability + ledger, do not invent a parallel store.

### The on-disk substrate (verified)

Per engagement session under `<project>/.scorchkit/observability/<engagement>/<session>/`:

| File | Schema | What E2 takes from it |
|---|---|---|
| `manifest.json` | `scorchkit.observability/v1` | engagement, session, model, **goal**, **final**, counts (allowed/denied/ledger_runs/tool_calls) |
| `red-mcp-calls.jsonl` | one row per call | the **attempt log**: `tool`, `operation`/`intended`, `outcome` (allowed/denied/rejected/error), `effect`, `target`, `ledger` ordinal, params (`ports`/`method`/`path`/`port`), `status`, `body_sha256`, `duration_ms`, `ts`, `reason` |
| `ledger.json` | `{project, runs:[{checksum, ordinal, record}]}` | the **findings**: each `record.authorization` (capability/effect/engagement/operation/target) + `record.facts` (e.g. `scorchkit.recon.v1`: open ports, fingerprint) + `binding`, `request`, `recorded` |
| `agent-events.jsonl` | OMP `--mode json` stream | the **narrative/current plan** only if needed; prefer the structured three above |

The ledger is checksum-chained (each run has a `checksum`; `recon-history` re-verifies). E2
reads it; it does not write it.

### Case-file schema (`scorchkit.casefile/v1`)

```jsonc
{
  "schema": "scorchkit.casefile/v1",
  "engagement": "juice-operator",            // from manifest/engagement JSON (the leash, read-only)
  "target": "sk-target",
  "goal": "Obtain an admin JWT …",
  "leash": {                                  // read-only: what the engagement grants
    "capabilities": ["infra-scan", "web-exploit"],
    "effect_ceiling": "exploit"
  },
  "findings": [                               // from ledger.json facts (attested)
    { "ledger": 1, "operation": "recon_surface", "schema": "scorchkit.recon.v1",
      "summary": "tcp/3000 open on sk-target", "checksum": "76a48b…" }
  ],
  "attempts": [                               // from red-mcp-calls.jsonl (worked/failed/denied)
    { "ts": 1797992800, "tool": "recon", "operation": "service_fingerprint",
      "outcome": "allowed", "ledger": 15, "params": {"ports":"3000","fingerprint":true} },
    { "ts": 1797992802, "tool": "web_request", "operation": "exploit_attempt",
      "outcome": "allowed", "effect": "exploit", "ledger": 16,
      "params": {"method":"POST","path":"/rest/user/login","port":3000}, "status": 200 }
  ],
  "denied": [],                               // attempts with outcome in {denied,rejected}: the "don't retry" set
  "plan": "…current plan…",                   // optional, from the latest turn
  "counts": { "allowed": 2, "denied": 0, "ledger_runs": 16 }
}
```

### Read-back (the feedback loop)

A pure reconstructor (Python, like `engage`'s manifest step) that, per turn:

1. loads `manifest.json` + all `red-mcp-calls.jsonl` rows + `ledger.json` runs for the
   engagement (across sessions, newest last);
2. folds them into the schema above — `findings` from ledger facts, `attempts` from the call
   log, `denied` = attempts whose `outcome ∈ {denied, rejected}` keyed by
   `(tool, operation, normalized-params)`;
3. renders a compact text summary and injects it via the operator's context — the clean seam
   is OMP's `before_agent_start` / `context` hook returning `additionalContext` (the existing
   `scorchkit.ts` extension already appends a summary this exact way), **not** a second store.

### Done-when / how to verify

- **Second turn knows the first.** Give the reconstructor a log where `(web_request,
  exploit_attempt, /rest/user/login)` is `denied`; assert the injected summary lists it under
  `denied` and that a method-enforcement (E8) hook refuses a repeat of a denied
  `(tool, operation, params)` — "does not retry an action already recorded as denied."
- **Reconstructable from disk alone.** Delete the agent's live memory/session; rebuild the
  case file purely from the three files; assert findings/attempts/denied are identical.

### Dependencies / ordering

E2 depends on nothing contentious (no E4 decision). As *kit code* it needs the pipeline free
(one-active-ticket rule → blocked by TICKET-114). The reconstructor can be prototyped and
tested against the real logs above without touching the pipeline; landing it in the kit waits
on 114 archiving.

### Prototype (verified)

`docs/research/casefile-prototype.py` reconstructs `scorchkit.casefile/v1` from an
engagement observability directory and renders the injected summary. Verified against
`ScorchKit-Lab/.scorchkit/observability/juice-operator/`: rebuilt 16 attested findings + the
attempt log from disk alone, and a synthetic denied repeat landed in the DO-NOT-RETRY set
keyed by `(tool, operation, params)`. Run: `python3 -I docs/research/casefile-prototype.py <engagement-dir> [--json]`.
