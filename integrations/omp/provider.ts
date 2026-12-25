// Synthetic chat completions only. One nonce, one assignment and one request allowance per process.
import { isDeepStrictEqual as equal } from 'node:util'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { root, check, sha, isolated } from './release.ts'
import { observations, schema, validate } from './protocol.ts'
import type { ReviewRecord } from './observability.ts'

export const model = 'scorchkit-fixture'
export const route = 'simulation/' + model
export const flags = [
  '--offline',
  '--no-prewalk',
  '--no-title',
  '--no-session',
  '--no-context-files',
  '--no-skills',
  '--no-rules',
  '--no-lsp',
  '--no-extensions',
  '--model',
  route,
]
export function environment(home: string, url: string, token: string) {
  const dir = join(home, '.omp', 'agent')
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  // A disposable command panel needs no predictive typing service.
  writeFileSync(join(dir, 'config.yml'), 'setupVersion: 3\nspelling:\n  autocomplete: "off"\n', {
    mode: 0o600,
    flag: 'wx',
  })
  writeFileSync(
    join(dir, 'models.yml'),
    JSON.stringify({
      providers: {
        simulation: {
          baseUrl: url,
          api: 'openai-completions',
          apiKey: 'SK_FIXTURE_TOKEN',
          models: [
            { id: model, reasoning: false, name: 'Synthetic review', contextWindow: 32768, maxTokens: 1024 },
          ],
        },
      },
    }),
    { mode: 0o600, flag: 'wx' },
  )
  return { HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin', SK_FIXTURE_TOKEN: token, LANG: 'en_US.UTF-8' }
}
function answer(input, scenario: string) {
  if (input.role === 'MANAGER' && scenario === 'hold')
    return {
      assignment: input.id,
      decision: 'hold',
      order: [],
      summary: 'Hold this round. No specialist review requested.',
    }
  const assignment = input.id
  if (input.role === 'MANAGER')
    return {
      assignment,
      decision: 'review',
      order: input.pending,
      summary: 'Request only outstanding reviews. Keep formal proof separate.',
    }
  if (input.role === 'CLOSE')
    return {
      assignment,
      summary:
        'Audit evidence conflicts with expected counts. Session and build evidence are incomplete. No control is verified.',
    }
  const [opinion, rationale] = {
    SESSION: ['needs_context', 'A click alone cannot establish invalidation.'],
    BUILD: ['needs_context', 'Missing release binding and issuer verification.'],
    TENANT: ['supports', 'Recorded reads support separation only for the observed operations.'],
    AUDIT: ['disputes', 'One of two expected events is missing.'],
  }[input.role]
  return { assignment, control: input.role, opinion, rationale }
}
export const scenarios = [
  'normal',
  'refusal',
  'malformed',
  'mismatch',
  'forged',
  'oversize',
  'denied',
  'timeout',
  'unavailable',
  'rate',
  'duplicate',
  'conflict',
  'wrong_model',
  'hold',
]
export async function agent(input, skill: string, scenario: string, id: string, signal: AbortSignal,
                            record: ReviewRecord, agentId: number) {
  check(scenarios.includes(scenario), 'invalid simulation')
  const token = randomUUID()
  const home = mkdtempSync(join(root, 'worker-'))
  const event = {
    schema: 'scorchkit.omp-usage/v1',
    role: input.role,
    session: id,
    model: route,
    assignment: input.id,
    input: 0,
    output: 0,
    requests: 0,
    ms: 0,
    reason: '',
    detail: '',
  }
  const start = Date.now()
  const prompt = JSON.stringify(input)
  let reply
  let modelEnd: ReturnType<ReviewRecord['begin']> | undefined
  let yieldEnd: ReturnType<ReviewRecord['begin']> | undefined
  let failed = false
  function fail(reason: string, detail: string) {
    if (!failed) Object.assign(event, { reason, detail })
    failed = true
  }
  const server = createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/v1/chat/completions') {
      res.writeHead(404).end()
      return
    }
    try {
      check(req.headers.authorization === 'Bearer ' + token, 'unknown caller')
      if (event.requests) {
        record.begin(agentId, 'completion', {}, token, 'denied')({ reason: 'extra_request_denied' }, 'denied')
        fail('failed', 'extra_request_denied')
        res.writeHead(403).end()
        return
      }
      event.requests++
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of req) {
        size += chunk.length
        check(size < 256000, 'oversize request')
        chunks.push(chunk)
      }
      const body = Buffer.concat(chunks).toString('utf8')
      const request = JSON.parse(body)
      check(
        request.messages.length === 2 &&
          request.messages[0].role === 'system' &&
          request.messages[0].content.includes(skill) &&
          request.messages[1].role === 'user',
        'role drift',
      )
      check(request.model === model && request.stream === true, 'unexpected model')
      check(request.tools?.length === 1 && request.tools[0].function.name === 'yield', 'unexpected tools')
      modelEnd = record.begin(agentId, 'completion', {
        messages: request.messages, tools: request.tools, model: request.model, stream: request.stream,
      }, token)
      const content = request.messages.at(-1).content
      const text = typeof content === 'string' ? content : content.map((x) => x.text).join('\n')
      check(text.includes(prompt), 'wrong brief')
      for (const [role, observation] of Object.entries(observations)) {
        if (role !== input.role) check(!body.includes(observation), 'mixed role context')
      }
      let data: Record<string, unknown> = answer(input, scenario)
      const errors = {
        refusal: ['refused_without_reason', 'explicit_refusal'],
        denied: ['policy_denied', 'policy_denied'],
        unavailable: ['unavailable', 'service_unavailable'],
        rate: ['unavailable', 'rate_limited'],
      }
      if (Object.hasOwn(errors, scenario)) fail(errors[scenario][0], errors[scenario][1])
      if (scenario === 'timeout') return
      if (scenario === 'rate' || scenario === 'unavailable' || scenario === 'denied') {
        res.writeHead({ rate: 429, unavailable: 503, denied: 403 }[scenario]).end()
        return
      }
      if (scenario === 'duplicate') data.order = [...input.pending, input.pending[0]]
      if (scenario === 'malformed') data.opinion = 123
      if (scenario === 'mismatch') data.assignment = 'f'.repeat(64)
      if (scenario === 'forged') data.author_sha256 = 'b'.repeat(64)
      if (scenario === 'oversize') data.rationale = 'é'.repeat(300)
      if (scenario === 'conflict') data.control = 'BUILD'
      if (scenario === 'wrong_model') fail('failed', 'model_mismatch')
      const args = failed ? { error: event.detail } : { data }
      const delta = {
        role: 'assistant',
        tool_calls: [
          {
            index: 0,
            id: 'call_' + id,
            type: 'function',
            function: { name: 'yield', arguments: JSON.stringify(args) },
          },
        ],
      }
      const usage = {
        prompt_tokens: Math.ceil(Buffer.byteLength(body) / 4),
        completion_tokens: Math.ceil(Buffer.byteLength(JSON.stringify(args)) / 4),
      }
      event.input = usage.prompt_tokens
      event.output = usage.completion_tokens
      const packet = {
        id,
        model: scenario === 'wrong_model' ? 'unapproved' : model,
        object: 'chat.completion.chunk',
        created: 1,
        usage,
        choices: [{ index: 0, delta, finish_reason: 'tool_calls' }],
      }
      if (!failed || scenario === 'refusal') {
        modelEnd({ content: '', tools: [delta.tool_calls[0].function] })
        modelEnd = undefined
        yieldEnd = record.begin(agentId, 'yield', args, token)
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end('data: ' + JSON.stringify(packet) + '\n\ndata: [DONE]\n\n')
    } catch {
      fail('failed', 'unexpected_request')
      res.writeHead(400).end()
    }
  })
  server.requestTimeout = 5000
  server.maxConnections = 2
  try {
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    check(address && typeof address !== 'string', 'no listener')
    const env = environment(home, 'http://127.0.0.1:' + address.port + '/v1', token)
    const [executable, ...args] = isolated(address.port)
    signal.throwIfAborted()
    const child = spawn(
      executable,
      [
        ...args,
        ...flags,
        '--no-tools',
        '--agent-name',
        'scorch-' + input.role.toLowerCase(),
        '--session-id',
        id,
        '--system-prompt',
        skill,
        '--max-time',
        '15',
        '--output-schema',
        JSON.stringify(schema(input)),
        '--output-schema-mode',
        'strict',
        '-p',
        prompt,
      ],
      { env, cwd: home, stdio: ['ignore', 'pipe', 'ignore'], detached: true },
    )
    const stop = () => {
      try {
        if (child.pid) process.kill(-child.pid, 'SIGKILL')
      } catch {
        /* already exited */
      }
    }
    const abort = () => {
      fail('interrupted', 'cancelled')
      stop()
    }
    signal.addEventListener('abort', abort, { once: true })
    const deadline = setTimeout(
      () => {
        fail('timed_out', 'deadline')
        stop()
      },
      ['timeout', 'rate', 'denied', 'unavailable'].includes(scenario) ? 5000 : 20000,
    )
    child.once('close', () => {
      clearTimeout(deadline)
      signal.removeEventListener('abort', abort)
    })
    let output = ''
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      if (Buffer.byteLength(output) + Buffer.byteLength(chunk) > 16384) {
        fail('failed', 'output_limit')
        stop()
      } else output += chunk
    })
    const [code, killed] = await once(child, 'close')
    if (killed) fail('timed_out', 'child_stopped')
    if (code !== 0 || event.requests !== 1) fail('failed', code === 4 ? 'schema_violation' : 'agent_exit')
    if (!failed) {
      const parsed = JSON.parse(output)
      validate(input, parsed)
      check(equal(parsed, answer(input, scenario)), 'unexpected fixture response')
      reply = parsed
    }
  } catch {
    fail('failed', 'invalid_response')
  } finally {
    server.close()
    server.closeAllConnections()
    rmSync(home, { recursive: true, force: true })
    event.ms = Date.now() - start
    if (modelEnd) modelEnd({ reason: event.detail }, 'failed')
    if (yieldEnd) yieldEnd(reply ?? { reason: event.detail }, reply ? 'returned' : 'failed')
  }
  return { event, reply, author: sha('omp-session/v1:' + id) }
}
