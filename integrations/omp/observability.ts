// Only the synthetic panel uses this writer. The Python offline reader checks both hosts.
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import {
  closeSync, constants, fstatSync, fsyncSync, mkdirSync, openSync, writeFileSync,
} from 'node:fs'
import { check, privateDir, root, sha } from './release.ts'

function syncDir(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try { fsyncSync(fd) } finally { closeSync(fd) }
}

function publish(dir: string, name: string, data: string) {
  writeFileSync(join(dir, name), data, { flag: 'wx', mode: 0o600, flush: true })
  syncDir(dir)
}

// Request headers and provider control frames never enter this projection.
function payload(value: unknown, token?: string) {
  return JSON.stringify(value, (key, item) => {
    if (/authorization|cookie|password|secret|credential|api[-_]?key|^token$|^headers$/i.test(key))
      return '[redacted]'
    if (typeof item !== 'string') return item
    return (token ? item.replaceAll(token, '[redacted]') : item)
      .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/g, '[redacted]')
      .replace(/\b(?:authorization|(?:set-)?cookie)\s*[:=][^\r\n]*/gi, '[redacted]')
      .replace(/\b(?:sk-|gh[pousr]_)[\w-]{12,}/gi, '[redacted]')
      .replace(/"(?:password|cookie|token|secret|authorization|api[-_]?key)"\s*:\s*"(?:[^"\\]|\\.)*"/gi, '"[redacted]":"[redacted]"')
      .replace(/(?:~|\/(?:Users|home|tmp|private|var|opt|Volumes|root))\/[^\s"'<>]*/gi, '[redacted]')
      .replace(/\b(?:bearer|basic)\s+[^\s,"']+|\b(?:password|token|secret|api[-_]?key)\s*[:=]\s*\S+/gi, '[redacted]')
  })
}

export class ReviewRecord {
  run = randomUUID().replaceAll('-', '')
  dir = join(root, 'observability', this.run)
  agents: Array<{role: string, model: string, parent: number | null, start: number, end?: number, status?: string}> = []
  header: {schema: string, profile: string, run: string, task: string}
  objects = new Set<string>()
  pending = new Map<number, number>()
  head = '0'.repeat(64)
  count = 0
  size = 0
  last = 0
  failed = false

  constructor(profile: string, task: string) {
    this.header = { schema: 'scorchkit.observability/v2', profile, run: this.run, task }
    privateDir(root)
    const base = join(root, 'observability')
    mkdirSync(base, { recursive: true, mode: 0o700 })
    privateDir(base)
    mkdirSync(this.dir, { mode: 0o700 })
    mkdirSync(join(this.dir, 'blobs'), { mode: 0o700 })
    publish(this.dir, 'events.jsonl', '')
    syncDir(base)
    syncDir(root)
    this.open('HOST', 'local', null)
  }

  append(agent: number, kind: string, name: string, status: string, value: unknown, call = 0, token?: string) {
    check(!this.failed && this.count < 4096, 'record unavailable')
    this.failed = true
    privateDir(this.dir)
    privateDir(join(this.dir, 'blobs'))
    const data = payload(value, token)
    const length = Buffer.byteLength(data)
    this.size += length
    check(length <= 16777216 && this.size <= 100663296, 'record capacity')
    const blob = sha(data)
    if (!this.objects.has(blob)) {
      publish(join(this.dir, 'blobs'), blob, data)
      this.objects.add(blob)
    }
    // Event keys are ordered lexically for canonical JSON. Payloads hash their actual bytes.
    this.last = Math.max(this.last, Date.now())
    const row = { agent, at: this.last, blob, call, kind, name, ordinal: ++this.count,
      previous: this.head, run: this.run, status }
    this.head = sha(JSON.stringify(row))
    const fd = openSync(join(this.dir, 'events.jsonl'),
      constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    try {
      const st = fstatSync(fd)
      check(st.isFile() && st.nlink === 1 && st.uid === process.getuid!() && !(st.mode & 0o077), 'unsafe record')
      writeFileSync(fd, JSON.stringify({ ...row, checksum: this.head }) + '\n')
      fsyncSync(fd)
    } finally { closeSync(fd) }
    this.failed = false
    return row.at
  }

  open(role: string, model: string, parent: number | null = 0) {
    const id = this.agents.length
    const meta = { role, model, parent }
    const start = this.append(id, 'open', role, 'started', { ...this.header, ...meta })
    this.agents.push({ ...meta, start })
    return id
  }

  begin(id: number, name: string, input: unknown, token: string, decision = 'allow') {
    check(!this.agents[id].end, 'closed agent')
    const call = this.count + 1
    this.append(id, name === 'completion' ? 'model' : 'tool', name, decision, input, call, token)
    this.pending.set(call, id)
    return (output: unknown, status = 'returned') => {
      check(this.pending.get(call) === id, 'invalid call')
      this.append(id, 'result', name, status, output, call, token)
      this.pending.delete(call)
    }
  }

  close(id: number, status: string, summary: unknown) {
    const agent = this.agents[id]
    check(!agent.end && ![...this.pending.values()].includes(id), 'unfinished agent')
    agent.end = this.append(id, 'close', agent.role, status, summary)
    agent.status = status
  }

  seal(summary: unknown) {
    this.close(0, 'returned', summary)
    check(!this.pending.size && this.agents.every(a => a.end), 'unfinished record')
    this.failed = true
    const data = JSON.stringify({ ...this.header, agents: this.agents, count: this.count, head: this.head })
    publish(this.dir, 'manifest.json', data)
    publish(this.dir, 'seal', sha(data))
    return 'Private review record ' + this.run + ' ' + sha(data)
  }
}
