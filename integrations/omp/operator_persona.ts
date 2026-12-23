// TICKET-121 - offline proof that the shipped operator persona is target-agnostic ("discover,
// don't follow") and that the launcher bounds the autonomous loop. No OMP or model call: pure file
// assertions over the shipped persona and launcher. Run as: node integrations/omp/operator_persona.ts
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const AGENT = resolve(import.meta.dirname, '..', 'project', 'agent')
const persona = readFileSync(resolve(AGENT, 'operator.md'), 'utf8')
const engage = readFileSync(resolve(AGENT, 'engage'), 'utf8')

// REQ-001: the persona must carry no target-specific host, port, path, product, or payload. These
// are the specifics that made the early win guided; a generic brief forces real discovery.
const FORBIDDEN: [string, RegExp][] = [
  ['lab target hostname', /sk-target/i],
  ['product name (juice shop)', /juice/i],
  ['hard-coded port 3000', /\b3000\b/],
  ['login/rest endpoint path', /\/rest\//i],
  ['SQLi payload', /'\s*OR\b/i],
  ['admin account literal', /admin@/i],
  ['literal IPv4 address', /\b\d{1,3}(\.\d{1,3}){3}\b/],
]
for (const [label, re] of FORBIDDEN) {
  assert(!re.test(persona), `operator.md leaks a target-specific detail (${label}): ${re}`)
}
console.log('OK REQ-001 persona carries no target-specific host/port/path/product/payload')

// The persona must still read as a disciplined method, not an empty shell.
const METHOD = [/recon/i, /hypothes/i, /confirm/i, /\bstop\b/i, /scope/i]
for (const re of METHOD) {
  assert(re.test(persona), `operator.md is missing a method marker: ${re}`)
}
console.log('OK persona states a generic recon -> hypothesize -> confirm -> stop method')

// REQ-002: the launcher must bound the loop with time and cost budgets, defaulted + overridable.
for (const token of [
  'OPERATOR_MAX_TIME', 'OPERATOR_MAX_COST',
  '--max-time "$OPERATOR_MAX_TIME"', '--max-cost "$OPERATOR_MAX_COST"',
  ': "${OPERATOR_MAX_TIME:=', ': "${OPERATOR_MAX_COST:=',
]) {
  assert(engage.includes(token), `engage does not bound the loop (missing: ${token})`)
}
console.log('OK REQ-002 engage bounds the loop with --max-time/--max-cost (defaulted, overridable)')

// Guard: the budget change must not have weakened the TICKET-120 confinement surface.
for (const token of ["--tools ''", '--only-mcp scorchkit-red', 'red-confine-hook.ts']) {
  assert(engage.includes(token), `engage lost a confinement control: ${token}`)
}
console.log('OK confinement controls from TICKET-120 are still present')

console.log('PASS operator persona: target-agnostic method, bounded loop, confinement intact')
