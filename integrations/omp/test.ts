// Black-box checks. Start from an empty installation and use only installed entry points.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
  rmSync,
  existsSync,
  renameSync,
  createReadStream,
  readdirSync,
  appendFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { setTimeout as wait } from 'node:timers/promises'
import { createHash } from 'node:crypto'

const [omp, engine] = process.argv.slice(2)
assert(omp && engine, 'supply OMP and Rust binaries')
const work = mkdtempSync('/private/tmp/skomp-')
const app = join(work, 'app')
const node = process.execPath
const launch = join(app, 'launch.ts')
const reader = join(import.meta.dirname, '../project/analysis/review.py')
const options = { encoding: 'utf8' as const, timeout: 90000, killSignal: 'SIGKILL' as const }
const socket = join(work, 'tmux')
const tmux = (...args: string[]) =>
  execFileSync('tmux', ['-S', socket, '-f', '/dev/null', ...args], { ...options, timeout: 5000 })
const read = (path: string) => JSON.parse(readFileSync(path, 'utf8'))
function latest(id: string) {
  const dir = join(app, 'rounds', id)
  return join(dir, readdirSync(dir).filter((n) => n.endsWith('.json')).length + '.json')
}
function deny(args: string[]) {
  const result = spawnSync(node, args, options)
  assert.equal(result.status, 1)
  assert.equal(result.stdout, '')
  assert(!result.stderr.includes('SENSITIVE'))
  return result.stderr
}
async function until(test: () => boolean) {
  const end = Date.now() + 70000
  while (!test()) {
    assert(Date.now() < end, 'interactive deadline')
    await wait(200)
  }
}
async function screen(expected: string) {
  await until(() => tmux('capture-pane', '-p').includes(expected))
}
async function command(line: string, expected: string) {
  tmux('send-keys', '/scorch ' + line, 'Enter')
  await screen(expected)
  console.log('OMP', line, expected)
}
async function quit() {
  tmux('send-keys', '/quit', 'Enter')
  await until(() => !readdirSync(app).some((n) => n.startsWith('ui-')))
}
try {
  const installer = join(import.meta.dirname, 'install.ts')
  const checksum = createHash('sha256')
  for await (const bytes of createReadStream(engine)) checksum.update(bytes)
  const trusted = checksum.digest('hex')
  deny([installer, join(work, 'bad'), installer, engine, trusted])
  deny([installer, join(work, 'wrong'), omp, engine, '0'.repeat(64)])
  const pin = execFileSync(node, [installer, app, resolve(omp), resolve(engine), trusted], options).trim()
  const cli = (...args: string[]) => execFileSync(node, [launch, pin, ...args], options)
  const reject = (...args: string[]) => deny([launch, pin, ...args])
  const start = async () => {
    await until(() => spawnSync('tmux', ['-S', socket, 'has-session'], { timeout: 2000 }).status !== 0)
    tmux('new-session', '-d', '-x', '160', '-y', '38', '-s', 'offline', node, launch, pin)
    await screen('ScorchKit · synthetic')
    tmux('send-keys', 'are you working', 'Enter')
    await screen('Offline panel ready')
    tmux('send-keys', '/scorhc doctor', 'Enter')
    await screen('Unknown command. Try /scorch doctor.')
    await command('doctor', 'six skills matched')
    assert.doesNotMatch(tmux('capture-pane', '-p', '-S', '-'), /provider retries|EPERM/)
    console.log('Plain text and typo handled locally, doctor still available')
  }
  deny([launch, '0'.repeat(64), 'doctor'])
  reject('review', '../SENSITIVE')
  await start()
  await command('models', 'no fallback')
  await command('review sample 8 refusal', 'SESSION refused_without_reason')
  await command('usage sample', 'no charges')
  const partial = read(latest('sample'))
  assert.equal(partial.report.handoff.returned, 3)
  assert.equal(partial.report.handoff.closing, 'blocked')
  await quit()
  reject('close', 'sample')
  await start()
  await command('status sample', 'opinions 3/4')
  await command('resume sample', 'closer pending')
  await command('close sample', 'closer returned')
  await command('report sample', 'Checkpoint')
  await quit()
  const file = latest('sample')
  const final = read(file)
  assert.deepEqual(final.events.slice(0, 5), partial.events)
  assert.deepEqual(
    final.events.slice(5).map((e) => e.role),
    ['SESSION', 'CLOSE'],
  )
  assert.equal(new Set(final.events.map((e) => e.result.author)).size, 7)
  assert.equal(final.report.handoff.verified_controls, 0)
  assert.equal(final.report.workflow.decision, 'awaiting_evidence')
  assert.equal(final.report.session.open_cases, 2)
  assert.deepEqual(
    JSON.parse(
      execFileSync(resolve(engine), ['review-controls', '--fixture'], {
        ...options,
        input: JSON.stringify(final.request),
      }),
    ),
    final.report,
  )
  for (const view of ['agents', 'evidence', 'project', 'decisions', 'gaps'])
    assert(cli(view, 'sample').includes('verified 0'))
  reject('review', 'sample')
  reject('resume', 'sample')
  reject('close', 'sample')
  const original = join(app, 'rounds', 'sample')
  const moved = join(app, 'rounds', 'moved')
  renameSync(original, moved)
  reject('status', 'moved')
  renameSync(moved, original)
  rmSync(file)
  reject('status', 'sample')
  writeFileSync(file, JSON.stringify(partial), { mode: 0o600 })
  reject('status', 'sample')
  rmSync(file)
  const intent = latest('sample')
  const { hash, ...altered } = read(intent)
  altered.events.at(-1).session = altered.events[1].session
  const changed = createHash('sha256').update(JSON.stringify(altered)).digest('hex')
  writeFileSync(intent, JSON.stringify({ hash: changed, ...altered }))
  writeFileSync(join(original, '.head'), changed)
  reject('status', 'sample')
  console.log('Independent Rust replay matched. Duplicate sessions and stale snapshots rejected.')
  await start()
  reject('status', 'sample')
  tmux('send-keys', '/scorch review stopped 10 timeout', 'Enter')
  const stopped = join(app, 'rounds', 'stopped')
  await until(
    () => existsSync(join(stopped, '5.json')) && readdirSync(app).some((n) => n.startsWith('worker-')),
  )
  const pid = Number(tmux('display-message', '-p', '#{pane_pid}').trim())
  assert(Number.isSafeInteger(pid) && pid > 1)
  process.kill(pid, 'SIGTERM')
  await until(() => !readdirSync(app).some((n) => /^(ui|worker)-/.test(n)))
  assert.match(cli('status', 'stopped'), /interrupted/)
  assert.match(cli('resume', 'stopped'), /closer pending/)
  console.log('Interrupted interactive dispatch recovered')
  assert.match(cli('review', 'limited', '1'), /budget_exhausted/)
  reject('resume', 'limited')
  for (const [name, attempts, scenario] of [['exact', '5', 'normal'], ['retry', '6', 'refusal']]) {
    cli('review', name, attempts, scenario)
    if (scenario === 'refusal') cli('resume', name)
    const status = cli('status', name)
    assert.match(status, /opinions 4\/4 \| closer blocked \(budget exhausted\)/)
    assert.match(status, /Gaps CLOSE budget_exhausted/)
    const before = read(latest(name))
    assert.equal(before.report.handoff.closing, 'pending')
    assert.match(reject('close', name), /budget exhausted.*new round/)
    assert.match(reject('resume', name), /budget exhausted.*new round/)
    assert.deepEqual(read(latest(name)), before)
  }
  cli('review', 'finished', '6', 'normal')
  const closed = cli('close', 'finished')
  assert.match(closed, /closer returned/)
  const receipt = closed.match(/Private review record ([0-9a-f]{32}) ([0-9a-f]{64})/)
  assert(receipt)
  const records = join(app, 'observability')
  const last = join(records, receipt[1])
  const report = execFileSync('python3', ['-I', reader, 'report', last, '--pin', receipt[2]], options)
  assert.match(report, /CLOSE model completion/)
  assert.match(report, /CLOSE tool yield/)
  assert.match(report, /Audit evidence conflicts/)
  assert(!report.includes(work))
  assert.doesNotMatch(reject('resume', 'finished'), /budget exhausted/)
  assert.match(cli('review', 'held', '1', 'hold'), /MANAGER hold/)
  assert.doesNotMatch(reject('resume', 'held'), /budget exhausted/)
  console.log('Exhausted closing budgets reported without changing the formal report')
  for (const mode of ['hold', 'duplicate']) {
    const out = cli('review', mode, '3', mode)
    if (mode === 'hold') assert.match(out, /MANAGER hold/)
    const state = read(latest(mode))
    assert.equal(state.events.length, 1)
    assert.equal(state.manager?.decision, mode === 'hold' ? 'hold' : undefined)
    reject('resume', mode)
  }
  for (const [mode, reason] of Object.entries({
    malformed: 'failed',
    mismatch: 'failed',
    forged: 'failed',
    oversize: 'failed',
    conflict: 'failed',
    wrong_model: 'failed',
    denied: 'policy_denied',
    unavailable: 'unavailable',
    rate: 'unavailable',
    timeout: 'timed_out',
  })) {
    const name = mode.replace('_', '-')
    cli('review', name, '3', mode)
    const state = read(latest(name))
    assert.equal(state.report.handoff.outstanding.SESSION, reason, mode)
    assert.equal(state.report.handoff.returned, 1)
    assert.equal(state.report.handoff.closing, 'blocked')
    const event = state.events[2].result.event
    assert.equal(event.requests, 1)
    if (mode === 'timeout') assert.equal(event.detail, 'deadline')
    console.log(mode, event.detail, event.ms + 'ms')
  }
  const cards = []
  for (const dir of readdirSync(records)) {
    const record = join(records, dir)
    if (!existsSync(join(record, 'seal'))) {
      const opened = JSON.parse(readFileSync(join(record, 'events.jsonl'), 'utf8').split('\n')[0])
      const first = read(join(record, 'blobs', opened.blob))
      const stoppedId = JSON.stringify(['stopped', read(latest('stopped')).report.plan_id])
      assert.equal(first.task, createHash('sha256').update(stoppedId).digest('hex'))
      const rejected = spawnSync('python3', ['-I', reader, 'report', record], options)
      assert.equal(rejected.status, 1)
      assert.equal(rejected.stdout, '')
      continue
    }
    const manifest = read(join(record, 'manifest.json'))
    const result = spawnSync('python3', ['-I', reader, 'score', record], options)
    assert(result.stdout, [manifest.profile, result.stderr].join(' '))
    const card = JSON.parse(result.stdout)
    assert.equal(card.schema, 'scorchkit.scorecard/v2')
    assert.equal(card.calls.models - card.calls.refused, manifest.agents.length - 1)
    if (dir === receipt[1]) assert.equal(card.verdict, 'PASS')
    cards.push(card)
  }
  assert(cards.some(c => c.profile === 'panel-review' && c.verdict === 'PASS'
    && c.calls.models === 5 && c.calls.tools === 5))
  assert(cards.some(c => c.profile === 'panel-resume' && c.verdict === 'PASS'))
  assert(cards.some(c => c.profile === 'panel-review' && c.verdict === 'FAIL'))
  console.log('Panel model calls, yield results, resume and pinned independent close verified.')
  appendFileSync(join(app, 'SESSION.md'), 'SENSITIVE')
  reject('doctor')
  assert.deepEqual(readdirSync(app).filter((n) => /^(ui|worker)-/.test(n)), [])
  console.log('OMP public integration passed')
} finally {
  if (existsSync(socket)) spawnSync('tmux', ['-S', socket, 'kill-server'], { timeout: 5000 })
  rmSync(work, { recursive: true, force: true })
}
