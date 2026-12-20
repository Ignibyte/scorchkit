// Installed in a fresh OMP context. Only the local host renders facts or approves an action.
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'

const file = (name: string) => join(process.env.SK_INBOX!, name)
let busy = false
let answer: string[] = []
let page = 0
let visible = ''
let step = 0
// OMP caps widgets at ten rows. Wrap before paging, including the source report.
function paint(ctx, delta = 0) {
  const columns = Math.max(18, (process.stdout.columns || 80) - 7)
  const size = Math.min(9, Math.max(2, (process.stdout.rows || 24) - 12))
  const rows: string[] = []
  for (let line of answer) {
    while (line.length > columns) {
      const space = line.lastIndexOf(' ', columns)
      const count = space > columns / 2 ? space : columns
      rows.push(line.slice(0, count))
      line = line.slice(count).trimStart()
    }
    rows.push(line)
  }
  const total = Math.max(1, Math.ceil(rows.length / size))
  page = Math.max(0, Math.min(page + delta, total - 1))
  const shown = rows.slice(page * size, (page + 1) * size)
  if (total > 1) shown.push('Page ' + (page + 1) + '/' + total + '   ·   next / back')
  ctx.ui.setWidget('review', shown)
}
async function render(text: string, ctx) {
  if (busy) {
    ctx.ui.notify('The previous request is still running.', 'warning')
    return
  }
  if (answer.length && /^(next|back)( page)?$/i.test(text)) {
    paint(ctx, /^next/i.test(text) ? 1 : -1)
    return
  }
  answer = []
  visible = ''
  page = 0
  busy = true
  try {
    const id = randomUUID()
    const tmp = file(id)
    if (Buffer.byteLength(text) > 2048) throw new Error('input limit')
    if (existsSync(file('request'))) throw new Error('busy')
    writeFileSync(tmp, JSON.stringify({ id, text }), { flag: 'wx', mode: 0o600 })
    renameSync(tmp, file('request'))
    if (text) ctx.ui.setWidget('review', ['ScorchKit  /  Reading the selected review...'])
    const until = Date.now() + 90000
    while (Date.now() < until) {
      if (existsSync(tmp)) {
        const lines = JSON.parse(readFileSync(tmp, 'utf8'))
        unlinkSync(tmp)
        if (!Array.isArray(lines) || !lines.every(x => typeof x === 'string')) throw new Error('invalid view')
        answer = lines
        visible = id
        paint(ctx)
        return
      }
      await new Promise(resolve => setTimeout(resolve, 40))
    }
    throw new Error('timeout')
  } catch {
    ctx.ui.setWidget('review', ['ScorchKit  /  No answer available. Check the session or shorten the question.'])
  } finally {
    busy = false
  }
}

export default function extension(api) {
  let timer: ReturnType<typeof setInterval>
  api.on('session_start', async (_event, ctx) => {
    api.setActiveTools([])
    ctx.ui.setStatus('review', 'ScorchKit · saved records · /quit to close')
    await render('', ctx)
    // Only repaint the matching question. No background prompt or network access.
    timer = setInterval(() => {
      if (busy || !visible || !existsSync(file('progress'))) return
      try {
        const update = JSON.parse(readFileSync(file('progress'), 'utf8'))
        if (update.id !== visible || !Number.isSafeInteger(update.step) || update.step <= step ||
            !Array.isArray(update.rows) || !update.rows.every(x => typeof x === 'string')) return
        step = update.step
        answer = update.rows
        paint(ctx)
      } catch {
        ctx.ui.setWidget('review', ['Progress unavailable. Use “readings” to reopen the result.'])
      }
    }, 200)
    timer.unref()
  })
  api.on('session_shutdown', () => clearInterval(timer))
  api.on('input', async (event, ctx) => {
    const text = event.text.trim()
    if (text === '/quit' || text === '/q') return
    await render(text, ctx)
    return { handled: true }
  })
  api.registerCommand('review', {
    description: 'Show the saved review. Try /review help',
    handler: async (args, ctx) => render(args, ctx),
  })
}
