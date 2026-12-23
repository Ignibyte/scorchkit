// E1 enforcement-mechanism spike — proof hook for OMP 19.8.4.
// Loaded with `omp --hook e1-grant-hook.ts`. Touches no target; blocks locally.
//
// Proves three things the engagement loop needs from the runtime's hooks:
//   (a) require a plan/selection step before any effectful action
//   (b) reject a tool call outside the sub-task's assigned tool grant
//   (c) halt the turn
//
// Enforcement decisions are emitted to E1_PROOF_LOG so the proof is checkable
// from on-disk state even in --print/json mode.

import { appendFileSync } from 'node:fs'
import { existsSync } from 'node:fs'

const LOG = process.env.E1_PROOF_LOG || '/tmp/e1-proof.log'
// The sub-task's tool grant (b). Anything outside this set is refused.
const GRANT = (process.env.E1_GRANT || '').split(',').map((s) => s.trim()).filter(Boolean)
// Tools that count as "effectful" and therefore require a prior plan (a).
const EFFECTFUL = (process.env.E1_EFFECTFUL || '').split(',').map((s) => s.trim()).filter(Boolean)
// Presence of this file is the "a plan exists" marker (a).
const PLAN_MARKER = process.env.E1_PLAN_MARKER || ''

function record(entry: Record<string, unknown>) {
  appendFileSync(LOG, JSON.stringify({ ts: Date.now(), ...entry }) + '\n')
}

export default function e1(api) {
  record({ event: 'hook_loaded', grant: GRANT, effectful: EFFECTFUL, planMarker: PLAN_MARKER })

  api.on('tool_call', async (event, _ctx) => {
    const name: string = event.toolName ?? event.toolCall?.name ?? 'unknown'

    const HALT = process.env.E1_HALT === '1' // (c) throw instead of deny → aborts the turn

    // (b) grant enforcement — refuse any tool outside the assigned grant.
    if (GRANT.length > 0 && !GRANT.includes(name)) {
      const reason = `E1(b): tool "${name}" is outside the sub-task grant [${GRANT.join(', ')}]`
      record({ event: HALT ? 'halted' : 'blocked', clause: HALT ? 'c' : 'b', tool: name, reason })
      if (HALT) throw new Error(reason)
      return { block: true, reason }
    }

    // (a) plan-before-act — refuse an effectful tool until a plan marker exists.
    if (EFFECTFUL.includes(name) && PLAN_MARKER && !existsSync(PLAN_MARKER)) {
      const reason = `E1(a): no plan recorded before effectful tool "${name}"`
      record({ event: 'blocked', clause: 'a', tool: name, reason })
      return { block: true, reason }
    }

    record({ event: 'allowed', tool: name })
    return undefined
  })
}
