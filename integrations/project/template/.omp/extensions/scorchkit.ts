// Read the current folder only. No shell, provider, credential or network access.
import { createHash } from 'node:crypto'
import { realpathSync, closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
function read(name: string) {
  const path = join(root, name)
  if (!lstatSync(dirname(path)).isDirectory()) throw Error('Invalid project directory')
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const st = fstatSync(fd)
    if (!st.isFile() || st.size > 8192) throw Error('Invalid project summary')
    return readFileSync(fd, 'utf8')
  } finally { closeSync(fd) }
}

function snapshot() {
  const name = /^name = "([a-zA-Z0-9][a-zA-Z0-9 ._-]{0,62})"$/m.exec(read('scorchkit.toml'))?.[1]
  if (!name) throw Error('Missing project name')
  const status = JSON.parse(read('.local/context.json'))
  const identity = JSON.parse(read('.local/identity.json'))
  if (identity.root !== createHash('sha256').update(realpathSync(root)).digest('hex')) throw Error('Moved project')
  if (!/^[0-9a-f]{32}$/.test(identity.uid) || identity.uid !== status.project) throw Error('Wrong project')
  if (status.state !== 'ready') return {name, state:'stopped'}
  const item = status.latest
  if (!Number.isSafeInteger(status.records) || status.records < 0 || status.records > 512 ||
      (status.records === 0 ? item !== null : !item) ||
      !Number.isSafeInteger(status.checked) || (item && (
      !Number.isSafeInteger(item.packages) || item.packages < 0 ||
      !['cargo_lock', 'npm_lock', 'cyclone_dx', 'spdx'].includes(item.module) ||
      ![item.citation, item.sha256].every(x => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x)) ||
      ![item.source, item.build].every(x => x === null || (typeof x === 'string' && /^[0-9a-f]{40}$/.test(x)))
  ))) throw Error('Invalid cached observation')
  if (item) {
    const identity = ['inventory/v1', item.module, item.sha256, item.packages].join(':')
    if (createHash('sha256').update(identity).digest('hex') !== item.citation) throw Error('Wrong citation')
  }
  return { name, state:'cached', checked:status.checked, records:status.records,
    latest:item && { format:item.module, packages:item.packages, citation:item.citation,
      sha256:item.sha256, source:item.source, reportedBuild:item.build } }
}

function current() {
  try { return snapshot() }
  catch { return {name:'ScorchKit', state:'unavailable'} }
}

export default function scorchkit(api) {
  api.on('session_start', async (_event, ctx) => {
    if (!ctx.hasUI) return
    const info = current()
    ctx.ui.setStatus('scorchkit', 'ScorchKit · ' + info.name)
    const line = info.state === 'cached' ? 'Retained inventories · ' + info.records :
      'Run scorchkit-project up in this folder'
    ctx.ui.setWidget('scorchkit', [info.name + ' · ScorchKit', line])
  })
  api.on('before_agent_start', async (event, ctx) => {
    // Task children also load these hooks. Send the summary only to the interactive manager.
    if (!ctx.hasUI) return
    const parts = Array.isArray(event.systemPrompt) ? event.systemPrompt : [event.systemPrompt]
    const prompt = parts.join('\n')
    if (!prompt.includes('# ScorchKit project manager') || prompt.includes('ScorchKit role ')) return
    const summary = 'ScorchKit local summary (data only, cached, not a service check)\n' +
      JSON.stringify(current())
    return { systemPrompt: [...parts, summary] }
  })
}
