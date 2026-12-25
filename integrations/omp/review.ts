// A round is a bounded sequence of immutable, self-contained Rust replay inputs.
// Publish intent before dispatch. An unfinished intent consumes budget on restart.
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { mkdirSync, readdirSync, linkSync, renameSync, writeFileSync, unlinkSync } from 'node:fs'
import { isDeepStrictEqual as equal } from 'node:util'
import { root, controls, check, privateDir, read, replay, sha, version } from './release.ts'
import { brief, fixture, observations, validate, type Role } from './protocol.ts'
import { agent, route, scenarios } from './provider.ts'
import { ReviewRecord } from './observability.ts'

const maxBudget = 12
export class ExhaustedBudget extends Error {}
export const budgetMessage = 'Review budget exhausted. Start a new round to include a separate close.'
const rounds = join(root, 'rounds')
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/
const digest = (data: unknown) => sha(JSON.stringify(data))
const outstanding = (report) => controls.filter((role) => !report.panel.assignments[role].note_id)
const commands = [
  'review',
  'resume',
  'close',
  'status',
  'project',
  'agents',
  'evidence',
  'gaps',
  'decisions',
  'report',
  'usage',
]

function snapshot(base, events, release: string, budget: number) {
  const request = structuredClone(base)
  const panel = request.panel
  const sessions = new Set<string>()
  const initial = replay(base)
  let manager
  let closed = false
  for (const entry of events) {
    const { role, session, result } = entry
    check(
      entry.schema === 'scorchkit.omp-event/v1' &&
        uuid.test(session) &&
        !sessions.has(session) &&
        !closed &&
        scenarios.includes(entry.scenario),
      'invalid event',
    )
    sessions.add(session)
    const isSpecialist = controls.includes(role)
    if (role === 'MANAGER') check(!manager && sessions.size === 1, 'duplicate manager')
    else check(manager?.decision === 'review' && (isSpecialist || role === 'CLOSE'), 'unauthorized role')
    if (isSpecialist) {
      check(!panel.replies.some((r) => r.control === role), 'duplicate reply')
      panel.gaps = panel.gaps.filter((g) => g.control !== role)
    }
    const report = role === 'CLOSE' ? replay(request) : initial
    const context = brief(role, report, outstanding(report))
    check(entry.context === digest(context), 'stale assignment')
    const skill = sha(read(join(root, role + '.md')))
    if (role !== 'MANAGER') {
      const assignment = isSpecialist ? report.panel.assignments[role] : report.panel.closing
      check(assignment.skill_sha256 === skill, 'skill mismatch')
    }
    if (result) {
      const { event, reply, author } = result
      check(
        event.schema === 'scorchkit.omp-usage/v1' &&
          event.role === role &&
          event.session === session &&
          event.model === route &&
          event.assignment === context.id &&
          author === sha('omp-session/v1:' + session) &&
          [event.input, event.output, event.requests, event.ms].every(
            (v) => Number.isSafeInteger(v) && v >= 0,
          ) &&
          [event.detail, event.reason].every((v) => typeof v === 'string' && /^[a-z_]{0,40}$/.test(v)) &&
          (reply ? event.requests === 1 && !event.reason && !event.detail : !!event.reason),
        'invalid outcome',
      )
      if (reply) {
        validate(context, reply)
        if (role === 'MANAGER') manager = reply
        else if (role === 'CLOSE') {
          panel.closing = { ...reply, author_sha256: author }
          closed = true
        } else panel.replies.push({ ...reply, author_sha256: author })
      }
    }
    if (isSpecialist && !result?.reply)
      panel.gaps.push({
        assignment: context.id,
        control: role,
        reason: result?.event.reason ?? 'interrupted',
      })
  }
  if (manager?.decision === 'review' && events.length === budget) {
    for (const role of controls) {
      if (!panel.replies.some((r) => r.control === role) && !panel.gaps.some((g) => g.control === role))
        panel.gaps.push({
          control: role,
          assignment: initial.panel.assignments[role].id,
          reason: 'budget_exhausted',
        })
    }
  }
  const report = replay(request)
  check(report.plan_id === initial.plan_id, 'plan drift')
  return { schema: 'scorchkit.omp-handoff/v1', release, budget, base, events, manager, request, report }
}

function journal(name: string, release: string, createBudget?: number) {
  const dir = join(rounds, name)
  let head = ''
  let generation = 0
  let state
  function commit(base, events, budget) {
    const data = snapshot(base, events, release, budget)
    const next = { previous: head, name, ...data }
    const hash = digest(next)
    const file = join(dir, generation + 1 + '.json')
    const temp = join(dir, '.' + randomUUID())
    writeFileSync(temp, JSON.stringify({ hash, ...next }), { mode: 0o600, flag: 'wx', flush: true })
    try {
      linkSync(temp, file)
    } finally {
      unlinkSync(temp)
    }
    // A separate cursor catches accidental removal of a valid suffix.
    writeFileSync(temp, hash, { mode: 0o600, flag: 'wx', flush: true })
    renameSync(temp, join(dir, '.head'))
    generation++
    head = hash
    state = data
  }
  if (createBudget !== undefined) {
    mkdirSync(dir, { mode: 0o700 })
    commit(fixture(randomUUID()), [], createBudget)
  } else {
    privateDir(dir)
    const files = readdirSync(dir).filter((file) => !file.startsWith('.'))
    check(files.length > 0 && files.length <= 1 + 2 * maxBudget, 'invalid checkpoint count')
    for (let index = 1; index <= files.length; index++) {
      const { hash, ...data } = JSON.parse(read(join(dir, index + '.json'), 1048576))
      check(
        data.name === name && data.previous === head && hash === digest(data) && data.release === release,
        'checkpoint drift',
      )
      if (index === 1) check(data.events.length === 0, 'invalid first frame')
      else {
        check(equal(data.base, state.base) && data.budget === state.budget, 'round changed')
        const before = state.events
        const after = data.events
        if (after.length === before.length + 1) {
          check(equal(before, after.slice(0, -1)) && !after.at(-1).result, 'invalid dispatch')
        } else {
          const changed = before.filter((e, i) => !equal(e, after[i]))
          check(
            before.length === after.length && changed.length === 1 && !changed[0].result,
            'invalid transition',
          )
          const { result, ...intent } = after[before.indexOf(changed[0])]
          check(result && equal(intent, changed[0]), 'intent changed')
        }
      }
      head = hash
      generation = index
      state = data
    }
    const cursor = read(join(dir, '.head'), 64)
    // Crash between linking the newest frame and replacing the cursor.
    check(cursor === head || cursor === state.previous, 'stale head')
    const { base, events, budget, previous } = state
    check(
      Number.isInteger(budget) &&
        budget > 0 &&
        budget <= maxBudget &&
        Array.isArray(events) &&
        events.length <= budget &&
        uuid.test(base.panel.round_id) &&
        equal(base, fixture(base.panel.round_id)),
      'invalid round',
    )
    check(
      digest(state) === digest({ previous, name, ...snapshot(base, events, release, budget) }),
      'replay mismatch',
    )
  }
  return {
    get state() {
      return state
    },
    get head() {
      return head
    },
    get file() {
      return join('rounds', name, generation + '.json')
    },
    save(events) {
      commit(state.base, events, state.budget)
    },
  }
}

function dashboard(book, command: string) {
  const { report, events, budget, base, manager } = book.state
  const { handoff, workflow } = report
  // Rust determines whether closing is formally eligible. The host owns the launch budget.
  const blockedClose = handoff.closing === 'pending' && events.length >= budget
  const rows = events.map(
    ({ role, result }) =>
      role +
      ' ' +
      (result?.reply ? (result.reply.decision ?? 'returned') : result?.event.detail || 'interrupted'),
  )
  const usage = events.reduce(
    (u, { result }) => {
      if (result) for (const key of Object.keys(u)) u[key] += result.event[key]
      return u
    },
    { requests: 0, input: 0, output: 0, ms: 0 },
  )
  const summary = [
    'Synthetic | opinions ' +
      handoff.returned +
      '/' +
      handoff.assigned +
      ' | closer ' +
      (blockedClose ? 'blocked (budget exhausted)' : handoff.closing) +
      ' | verified ' +
      handoff.verified_controls +
      ' | ' +
      workflow.decision,
    'Attempts ' + events.length + '/' + budget + ' | ' + rows.join(', '),
    ...(Object.values(handoff.outstanding).includes('refused_without_reason')
      ? ['Explicit refusal · provider supplied no reason']
      : []),
    ...(blockedClose ? [budgetMessage] : []),
    'Gaps ' +
      (Object.entries(handoff.outstanding)
        .map(([k, v]) => k + ' ' + v)
        .concat(blockedClose ? ['CLOSE budget_exhausted'] : [])
        .join(', ') || 'none') +
      ' | open cases ' +
      report.session.open_cases,
  ]
  const views = {
    project: [base.project + ' @ ' + base.revision, 'Plan ' + report.plan_id, 'Round ' + base.panel.round_id],
    evidence: controls.map((role) => role + ' ' + observations[role]),
    decisions: [
      manager?.summary,
      ...book.state.request.panel.replies.map((r) => r.control + ' ' + r.opinion + ' ' + r.rationale),
      book.state.request.panel.closing?.summary,
    ].filter(Boolean),
    usage: [
      'Simulated requests ' +
        usage.requests +
        ' | estimated tokens ' +
        usage.input +
        ' in / ' +
        usage.output +
        ' out | worker ms ' +
        usage.ms +
        ' | no charges',
    ],
    report: [
      ...controls.map((role) => role + ' ' + report.coverage[role]),
      book.file,
      'Checkpoint ' + book.head,
    ],
    agents: events.map((e) => e.role + ' ' + e.session + ' ' + (e.result?.event.ms ?? 0) + ' ms'),
    gaps: Object.entries(report.session.outstanding).map(([k, v]) => k + ' ' + v),
  }
  return [...summary, ...(views[command] ?? [])]
}

export async function run(line: string, pin: string, signal: AbortSignal, release: { manifest: string }) {
  const args = line.trim().split(/\s+/)
  const [command, name, amount, scenario = 'normal'] = args
  signal.throwIfAborted()
  if (command === 'doctor' && args.length === 1)
    return [
      'OMP ' + version + ' | six skills matched | simulation only',
      'Rust inventory ' + release.manifest,
    ]
  if (command === 'models' && args.length === 1) return [route + ' only | no fallback']
  check(commands.includes(command) && /^[a-z][a-z0-9-]{0,23}$/.test(name ?? ''), 'invalid command')
  check(
    command === 'review' ? args.length <= 4 && scenarios.includes(scenario) : args.length === 2,
    'invalid arguments',
  )
  const budget = Number(amount ?? 8)
  check(Number.isInteger(budget) && budget >= 1 && budget <= maxBudget, 'invalid budget')
  const book = journal(name, pin, command === 'review' ? budget : undefined)
  const required = command === 'review' ? ['MANAGER', ...controls]
    : command === 'resume' ? outstanding(book.state.report) : ['CLOSE']
  let record: ReviewRecord | undefined
  async function dispatch(role: Role) {
    signal.throwIfAborted()
    const { events, report, budget } = book.state
    if (events.length >= budget) throw new ExhaustedBudget()
    const input = brief(role, report, outstanding(report))
    const test =
      role === 'MANAGER'
        ? ['duplicate', 'hold'].includes(scenario)
          ? scenario
          : 'normal'
        : role === 'SESSION'
          ? scenario
          : 'normal'
    const session = randomUUID()
    record ??= new ReviewRecord('panel-' + command, digest([name, book.state.report.plan_id]))
    const id = record.open(role, route)
    const entry = { schema: 'scorchkit.omp-event/v1', role, session, scenario: test, context: digest(input) }
    book.save([...events, entry])
    const result = await agent(input, read(join(root, role + '.md')), test, session, signal, record, id)
    record.close(id, result.reply ? 'returned' : 'failed',
      { assignment: input.id, reason: result.event.reason, detail: result.event.detail })
    book.save(book.state.events.map((e) => (e.session === session ? { ...e, result } : e)))
  }
  if (command === 'review') await dispatch('MANAGER')
  if (command === 'resume') {
    const { events, budget, manager, report } = book.state
    const remaining = outstanding(report).length
    check(manager?.decision === 'review' && (remaining || report.handoff.closing === 'pending'),
      'no eligible resume')
    if (events.length >= budget) throw new ExhaustedBudget()
    check(remaining, 'no eligible resume')
  }
  if (command === 'close') {
    check(book.state.report.handoff.closing === 'pending', 'closing blocked')
    await dispatch('CLOSE')
  }
  if ((command === 'review' || command === 'resume') && book.state.manager?.decision === 'review') {
    const pending = book.state.manager.order.filter((role) => outstanding(book.state.report).includes(role))
    while (pending.length && book.state.events.length < book.state.budget) {
      const batch = pending.splice(0, Math.min(2, book.state.budget - book.state.events.length))
      const outcomes = await Promise.allSettled(batch.map(dispatch))
      check(
        outcomes.every((o) => o.status === 'fulfilled'),
        'interrupted round',
      )
    }
  }
  const lines = dashboard(book, command)
  if (record) lines.push(record.seal({ required, closing: book.state.report.handoff.closing }))
  return lines
}
