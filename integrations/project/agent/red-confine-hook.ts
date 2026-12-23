// TICKET-120 - deny-by-default operator tool confinement for OMP 19.8.4.
//
// The engine is the authority on what an engagement may DO. The launcher derives the
// manager-delegated red tool names (see confine.py) and passes them in SCORCHKIT_RED_ALLOW.
// This hook is the RUNTIME enforcement of that delegation: the operator may call ONLY the
// delegated tools. Every other tool - OMP built-ins, shell, and any non-delegated red tool -
// is blocked. It fails closed: a missing or empty allowlist denies everything.
//
// Loaded with `omp --hook <ABSOLUTE path>`. A relative --hook path can fail OPEN (the load is
// skipped silently), so the launcher always passes an absolute path AND refuses to run unless
// the load sentinel this hook writes appears. Blocking shape ({ block: true, reason }) and the
// tool-name field were verified empirically against omp 19.8.4; a wrong shape fails open.
//
// Written in plain JS syntax inside a .ts file so both OMP (Bun) and Node (type-stripping)
// can load it: the offline confinement test imports decide() directly.
import { appendFileSync, writeFileSync } from 'node:fs'

export function parseAllow(raw) {
  return (raw || '').split(',').map((s) => s.trim()).filter(Boolean)
}

// Pure, testable decision. Returns a block verdict for anything not explicitly delegated;
// returns undefined (allow) only for a delegated tool. An empty allowlist denies everything.
export function decide(name, allow) {
  const list = Array.isArray(allow) ? allow : []
  if (list.length === 0 || !list.includes(name)) {
    return {
      block: true,
      reason: `operator confinement: tool "${name}" is not in the engine-delegated allowlist [${list.join(', ')}]`,
    }
  }
  return undefined
}

const ALLOW = parseAllow(process.env.SCORCHKIT_RED_ALLOW)
const SENTINEL = process.env.SCORCHKIT_CONFINE_SENTINEL || ''
const DECISIONS = process.env.SCORCHKIT_CONFINE_LOG || ''

function record(entry) {
  if (!DECISIONS) return
  try {
    appendFileSync(DECISIONS, JSON.stringify({ ts: Date.now(), ...entry }) + '\n')
  } catch (_e) {
    /* observability must never block enforcement */
  }
}

export default function redConfine(api) {
  // Prove the hook actually loaded, so the launcher can refuse to run the operator if it did
  // not. This is the guard against a mistyped --hook path silently leaving the surface open.
  if (SENTINEL) {
    try {
      writeFileSync(SENTINEL, JSON.stringify({ loaded: Date.now(), allow: ALLOW }))
    } catch (_e) {
      /* a failed sentinel write simply means the launcher's pre-flight will abort */
    }
  }
  record({ event: 'hook_loaded', allow: ALLOW })
  api.on('tool_call', async (event) => {
    const name = event.toolName ?? event.toolCall?.name ?? 'unknown'
    const verdict = decide(name, ALLOW)
    record({ event: verdict ? 'blocked' : 'allowed', tool: name, ...(verdict ? { reason: verdict.reason } : {}) })
    return verdict
  })
}
