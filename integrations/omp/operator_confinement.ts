// TICKET-120 - offline proof that the autonomous operator's live tool surface is confined to
// exactly the engine-delegated red tools, with built-ins and shell removed and a fail-closed
// launch. Every OMP invocation here is offline: render/introspect make no model call, and the
// pre-flight runs abort at model resolution. Run as: node integrations/omp/operator_confinement.ts <OMP_BIN>
import assert from 'node:assert/strict'
import { spawnSync, execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [omp] = process.argv.slice(2)
assert(omp, 'supply the OMP binary path')

const AGENT = resolve(import.meta.dirname, '..', 'project', 'agent')
const HOOK_SRC = join(AGENT, 'red-confine-hook.ts')
const CONFINE = join(AGENT, 'confine.py')
const ENGAGE = join(AGENT, 'engage')
const DOCKERFILE = resolve(import.meta.dirname, '..', 'project', 'Agent.Dockerfile')
const RECON = 'mcp__scorchkit_red_recon'
const WEB = 'mcp__scorchkit_red_web_request'
const BUILTINS = ['bash', 'eval', 'write', 'read', 'edit', 'glob', 'grep', 'task', 'web_search']

const work = mkdtempSync('/private/tmp/sk-confine-')
const opts = { encoding: 'utf8' as const, timeout: 90000, killSignal: 'SIGKILL' as const }
const runOmp = (args: string[], env: Record<string, string>, input = '') =>
  spawnSync(omp, args, { ...opts, cwd: work, input, env: { ...process.env, ...env } })

// A tiny stdio MCP server standing in for the engine-gated red server: it only needs to
// advertise the two red tool NAMES so OMP namespaces them; this test never calls them.
const STUB = `import sys, json
TOOLS=[{"name":"recon","description":"d","inputSchema":{"type":"object"}},
       {"name":"web_request","description":"d","inputSchema":{"type":"object"}}]
def send(i,r): sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":i,"result":r})+"\\n"); sys.stdout.flush()
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    try: req=json.loads(line)
    except: continue
    if "id" not in req: continue
    m=req.get("method")
    if m=="initialize": send(req["id"],{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"scorchkit-red","version":"0.1.0"}})
    elif m=="tools/list": send(req["id"],{"tools":TOOLS})
    elif m=="ping": send(req["id"],{})
    else: sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"error":{"code":-32601,"message":"no"}})+"\\n"); sys.stdout.flush()
`
const stub = join(work, 'stub-red.py')
writeFileSync(stub, STUB)
writeFileSync(join(work, '.mcp.json'), JSON.stringify({
  mcpServers: { 'scorchkit-red': { type: 'stdio', command: 'python3', args: ['-I', stub] } },
}))

// A hook that records exactly the tools OMP would send the model, then aborts before the
// provider call. This reads the live, post-flag tool surface without any model request.
const introOut = join(work, 'surface.log')
const INTRO = `import { appendFileSync } from 'node:fs'
export default function(api){
  api.on('before_provider_request', async (e)=>{
    const p=e?.payload||{}; const t=p.tools||[]
    appendFileSync(${JSON.stringify(introOut)}, JSON.stringify(Array.isArray(t)?t.map(x=>x?.name??x?.function?.name??x):t)+'\\n')
    throw new Error('ABORT_BEFORE_MODEL')
  })
}
`
const intro = join(work, 'introspect.ts')
writeFileSync(intro, INTRO)

function surface(extra: string[]): string[] {
  rmSync(introOut, { force: true })
  runOmp(['-p', '--mode', 'json', '--hook', intro, ...extra], {}, 'hi')
  assert(existsSync(introOut), 'introspection hook did not capture a provider request')
  const lines = readFileSync(introOut, 'utf8').trim().split('\n').filter(Boolean)
  return JSON.parse(lines[lines.length - 1])
}

// --- REQ-001: with --tools '' + --only-mcp, the surface is the red MCP tools, no built-in ---
const confined = surface(['--only-mcp', 'scorchkit-red', '--tools', ''])
assert(confined.includes(RECON) && confined.includes(WEB), `red tools missing from surface: ${confined}`)
for (const b of BUILTINS) {
  assert(!confined.includes(b), `built-in "${b}" is still on the confined surface: ${confined}`)
}
console.log('OK REQ-001 confined surface =', JSON.stringify(confined))

// Control: without --tools '' the built-ins ARE present - proves the flag is doing the work.
const open = surface(['--only-mcp', 'scorchkit-red'])
assert(open.includes('bash'), `control surface unexpectedly lacks bash: ${open}`)
console.log('OK control surface still exposes bash without --tools ""')

// --- fail-closed: the hook writes a load sentinel; a broken --hook writes none -------------
const goodSentinel = join(work, 'good.sentinel')
rmSync(goodSentinel, { force: true })
runOmp(['-p', '--mode', 'json', '--hook', HOOK_SRC, '--model', '__scorchkit_confine_preflight__'],
  { SCORCHKIT_CONFINE_SENTINEL: goodSentinel, SCORCHKIT_RED_ALLOW: WEB }, '')
assert(existsSync(goodSentinel), 'real hook failed to write its load sentinel')
console.log('OK fail-closed: real hook writes a load sentinel the launcher can verify')

const badSentinel = join(work, 'bad.sentinel')
rmSync(badSentinel, { force: true })
runOmp(['-p', '--mode', 'json', '--hook', join(work, 'does-not-exist.ts'), '--model', '__scorchkit_confine_preflight__'],
  { SCORCHKIT_CONFINE_SENTINEL: badSentinel, SCORCHKIT_RED_ALLOW: WEB }, '')
assert(!existsSync(badSentinel), 'a non-existent hook path still produced a sentinel (would run open)')
console.log('OK fail-closed: a broken --hook writes no sentinel, so the launcher aborts')

// --- REQ-002: decide() blocks everything not delegated, allows only the delegated set ------
const mjs = join(work, 'hook.mjs')
writeFileSync(mjs, readFileSync(HOOK_SRC, 'utf8')) // plain-JS-in-.ts, importable as ESM
const { decide } = await import(pathToFileURL(mjs).href)
assert(decide(WEB, [WEB]) === undefined, 'delegated tool was blocked')
assert(decide(RECON, [WEB])?.block === true, 'non-delegated red tool was not blocked')
assert(decide('bash', [WEB, RECON])?.block === true, 'built-in bash was not blocked')
assert(decide('report_issue', [WEB, RECON])?.block === true, 'non-delegated built-in was not blocked')
assert(decide(WEB, [])?.block === true, 'empty allowlist did not deny (fail-closed)')
assert(decide(WEB, undefined as unknown as string[])?.block === true, 'missing allowlist did not deny')
console.log('OK REQ-002 decide() is deny-by-default and fails closed')

// --- REQ-004: the allowlist is derived from the engagement's delegated capabilities --------
function derive(name: string, caps: string[], expectFail = false): string {
  const path = join(work, name)
  writeFileSync(path, JSON.stringify({ name: name.replace('.json', ''), capabilities: caps, effects: [], target: 't' }))
  const r = spawnSync('python3', ['-I', CONFINE, path], { encoding: 'utf8' })
  if (expectFail) {
    assert.notEqual(r.status, 0, `confine.py should fail for ${caps}`)
    assert.equal(r.stdout, '', 'a failed derivation must print no allowlist')
    return ''
  }
  assert.equal(r.status, 0, `confine.py failed for ${caps}: ${r.stderr}`)
  return r.stdout
}
assert.equal(derive('web.json', ['dast-scan']), WEB, 'dast-scan should delegate only web_request')
assert.equal(derive('both.json', ['infra-scan', 'dast-scan']), `${RECON},${WEB}`, 'both capabilities should delegate both tools')
assert.equal(derive('recon.json', ['infra-scan']), RECON, 'infra-scan should delegate only recon')
derive('cred.json', ['credential-use'], true) // no executor -> nothing runnable -> fail closed
derive('empty.json', [], true)
console.log('OK REQ-004 delegation-driven derivation (web-only, both, recon-only, and fail-closed)')

// --- wiring: the launcher and image actually use the confinement primitives ----------------
const engage = readFileSync(ENGAGE, 'utf8')
for (const token of ['confine.py', '--only-mcp scorchkit-red', "--tools ''", '--hook', 'red-confine-hook.ts',
  'SCORCHKIT_RED_ALLOW', 'exit 3', 'exit 4']) {
  assert(engage.includes(token), `engage launcher is missing the confinement wiring: ${token}`)
}
const docker = readFileSync(DOCKERFILE, 'utf8')
assert(docker.includes('COPY agent/confine.py') && docker.includes('COPY agent/red-confine-hook.ts'),
  'Agent.Dockerfile does not ship the confinement files into the image')
console.log('OK wiring: engage and Agent.Dockerfile use the confinement primitives')

rmSync(work, { recursive: true, force: true })
console.log('PASS operator confinement: delegated-only surface, deny-by-default hook, fail-closed launch')
