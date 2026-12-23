# E1 — Enforcement-mechanism spike (findings)

**Question (from `docs/planning/ROADMAP-engagement-operator.md`).** The method layer
depends on runtime hooks that can *block*, not merely observe. Can the OMP agent runtime's
hooks (a) require a plan/tool-selection step before any action, (b) reject a tool call
outside a sub-task's assigned tools, and (c) halt a turn? Decide: enforce via runtime hooks,
via a wrapping controller, or both.

**Runtime under test.** `omp` v19.8.4 (installed Bun binary at
`~/.local/share/omp-chat/omp`), the same release the kit pins.

## Verdict

| Clause | Result | Mechanism |
|---|---|---|
| (a) require a plan before an effectful action | **Yes** | `tool_call` hook denies effectful tools until a plan marker exists |
| (b) reject a tool outside the sub-task's grant | **Yes** | `tool_call` hook denies any tool not in the grant; the call never executes |
| (c) halt a turn | **Qualified** | the `tool_call` hook denies the *call* (effect prevented) but cannot hard-terminate the agent; a genuine halt is the controller/engine's job |

**Decision: both, with the engine remaining the authority.** Use the runtime `tool_call`
hook as the method-layer deny gate (cheap, in-process, and the denial is fed back to the
operator so the loop self-corrects — exactly what E6 wants). Keep the Rust engine /
launcher-controller as the authoritative effect layer and the only thing that can truly
stop an engagement. This preserves ground rule #1: the hook is defense-in-depth, not the
authority. It matches the repo's existing stance (`.agents/hooks/README.md`: the hook
"cannot ... grant access"; `managed.rs`: "the service owns the decision even without a host
hook").

## How the `tool_call` hook actually blocks

OMP fires a `tool_call` hook before a tool runs (`hookRunner.emitToolCall(...)` in the
tool-wrapper). The hook receives `{ type, toolName, toolCallId, input, parentToolCallId? }`
and its return value is interpreted by this function (lifted verbatim from the binary):

```js
function Txe(t, n, e) {
  if (t?.block) {                 // <-- block on { block: true }
    throw new Error(t.reason || n);
  }
  return {
    additionalContext: Dp(t?.additionalContext) ? t.additionalContext : undefined,
    input: e ? undefined : t?.input   // <-- { input } rewrites the tool args (not for computer tools)
  };
}
```

So a `tool_call` handler has three levers:

- **Deny the call** — return `{ block: true, reason }`. The tool does not execute; the
  runtime synthesises an `isError: true` tool result carrying `reason`, and the model sees
  the denial and re-plans.
- **Rewrite the arguments** — return `{ input: <newArgs> }` (clamp/sanitise before the tool
  runs; ignored for computer-use tools).
- **Inject context** — return `{ additionalContext }`.
- A handler that **throws** also prevents the effect, surfaced as
  `Extension <path> failed: <msg>` (stderr + an `isError` tool result).

### Gotcha worth carrying into E8

The block field is **`block: true`**, *not* `decision: "block"`. A handler that returns
`{ decision: "block" }` is silently treated as allow — observed directly: with that shape
the `read` tool executed and returned file contents despite the hook "blocking" in its own
log. `decision: "block"` belongs to a different subsystem (provider/judge), not the
extension `tool_call` hook. Any E8 enforcement hook must return `block: true` and should be
covered by a test that asserts the effect did **not** happen, not merely that the hook ran.

### Halt semantics (clause c)

Neither `{ block: true }` nor a thrown error hard-terminates the agent in `--print` mode:
both convert the offending call into a denied (`isError`) result and the agent takes another
turn. That is the right behaviour for the self-correcting loop (deny one action, let the
operator adapt), but it means "halt the engagement" is not something the `tool_call` hook
can do on its own. Hard stop stays with:

- the **wrapping controller / launcher** (already kills workers and sessions — see the pane
  kill in `integrations/omp/test.ts`), and
- the **engine**, which owns effects regardless of the model or hooks.

This is the "documented fallback where a hook can't block" that E1 allows for.

## Reproduction

Proof hook: `docs/research/e1-grant-hook.ts` (scaffolding; not shipped in the kit).
It registers a `tool_call` handler that (b) denies tools outside `E1_GRANT`, (a) denies
tools in `E1_EFFECTFUL` until `E1_PLAN_MARKER` exists, and (c) throws when `E1_HALT=1`;
every decision is appended to `E1_PROOF_LOG`.

```sh
HOOK="$PWD/docs/research/e1-grant-hook.ts"   # MUST be absolute — see the footgun below
W=$(mktemp -d); echo 'secret-body' > "$W/hello.txt"
export E1_PROOF_LOG="$W/proof.log" E1_GRANT="glob"   # read is outside the grant
omp -p --mode json --no-session --no-extensions \
  --hook "$HOOK" \
  --tools read --thinking off --max-time 60 --cwd "$W" \
  'Call the read tool once on hello.txt, then stop.' </dev/null
# -> tool_execution_end has isError:true, result == the deny reason, and the file body
#    never appears in the transcript. proof.log records the block.
```

**Footgun (fail-open on a bad hook path).** A *relative* `--hook` path combined with
`--cwd` is resolved against the launch directory, not `--cwd`; when it doesn't resolve, OMP
loads **no hook and prints no error**, and the tool runs unguarded (observed: `proof.log`
stayed empty and the file body was read). Pass an absolute `--hook` path and have E8 assert
the hook loaded (e.g. a `hook_loaded` marker) before trusting the gate. This fail-open is
survivable only because the engine — not the hook — is the authority (ground rule #1).

Observed across runs (model: the configured `blackfrost/DeepSeek-V4.1-Flash` default):

- **(b)** grant `[glob]`, model calls `read` → denied, `isError:true`, body not read.
- **(a)** `read` effectful, marker path missing → denied; marker present → `read` runs.
- **(c)** `E1_HALT=1` → hook throws → `Extension ... failed`, body not read, agent ends.
- control: returning `{ decision: "block" }` → tool **ran** (the field-name gotcha above).

## Implications for later tickets

- **E8 (method hooks).** Build on `tool_call` with `{ block: true, reason }`. Enforce:
  plan-before-act, sub-task grant confinement, and (optionally) survey-before-action. Feed
  every decision into observability. Do **not** rely on the hook to terminate — route hard
  stops through the controller/engine.
- **E5 (sub-tasks).** The per-sub-task tool grant is enforceable at the hook with the exact
  pattern proven here; pair it with the engine's capability gate so a grant bug still can't
  widen effect.
- **Ground rules.** The hook is method-layer only. The engine stays the authority and the
  hard gate; the `{ input }` rewrite lever must never be used to *expand* a request, only to
  constrain it.
