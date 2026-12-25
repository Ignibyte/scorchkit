import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createServer } from 'node:net'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { check, root, verify, isolated, read } from './release.ts'
import { budgetMessage, ExhaustedBudget, run } from './review.ts'
import { flags, environment } from './provider.ts'

const [pin, ...command] = process.argv.slice(2)
const controller = new AbortController()
const failure = 'Review stopped. Check release pin, command, round, budget and checkpoint.'
const lock = join(root, 'rounds', '.lock')
let busy = false
async function execute(line: string) {
  check(!busy && line.length <= 128, 'command unavailable')
  busy = true
  try {
    return await run(line, pin, controller.signal, await verify(pin))
  } finally {
    busy = false
  }
}

async function interactive() {
  const home = mkdtempSync(join(root, 'ui-'))
  const socket = join(home, 'review.sock')
  const daemonSocket = join(home, '.omp', 'run', 'daemon', 'daemon.sock')
  const server = createServer((client) => {
    client.on('error', () => client.destroy())
    client.setTimeout(90000, () => client.destroy())
    let request = ''
    client.on('data', async (chunk) => {
      request += chunk
      if (request.length > 128) return client.destroy()
      if (!request.endsWith('\n')) return
      client.pause()
      try {
        client.end(JSON.stringify(await execute(request)))
      } catch (error) {
        client.end(JSON.stringify([error instanceof ExhaustedBudget ? budgetMessage : failure]))
      }
    })
  })
  server.maxConnections = 2
  try {
    check(Buffer.byteLength(socket) < 100, 'choose shorter private directory')
    server.listen(socket)
    await once(server, 'listening')
    const env = environment(home, 'http://127.0.0.1:1/v1', randomUUID())
    const [file, ...args] = isolated()
    const ui = spawn(
      file,
      [...args, ...flags, '--tools=', '--trusted-extension', join(root, 'extension.ts')],
      {
        cwd: home,
        stdio: 'inherit',
        env: { ...env, TERM: 'xterm-256color', SK_SOCKET: socket, OMP_DAEMON_IDLE_GRACE_MS: '250' },
      },
    )
    const stop = () => {
      ui.kill('SIGTERM')
      const timer = setTimeout(() => ui.kill('SIGKILL'), 2000)
      ui.once('close', () => clearTimeout(timer))
    }
    controller.signal.addEventListener('abort', stop, { once: true })
    if (controller.signal.aborted) stop()
    const [code] = await once(ui, 'close')
    controller.signal.removeEventListener('abort', stop)
    check(code === 0, 'host exited')
  } finally {
    controller.abort()
    server.close()
    while (busy) await new Promise((resolve) => setTimeout(resolve, 25))
    // Allow OMP's idle helper to release its socket before removing its private home.
    for (let i = 0; i < 60 && existsSync(daemonSocket); i++) {
      await new Promise((resolve) => setTimeout(resolve, 25))
    }
    rmSync(home, { recursive: true, force: true })
  }
}

try {
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(sig, () => controller.abort())
  if (!command.length) await verify(pin)
  // Use SQLite's OS-backed exclusive lock without persisting any database rows.
  check(read(lock, 0) === '', 'invalid lock')
  const db = new DatabaseSync(lock, { allowExtension: false })
  try {
    db.exec('BEGIN EXCLUSIVE')
    if (command.length) console.log((await execute(command.join(' '))).join('\n'))
    else await interactive()
  } finally {
    db.close()
  }
} catch (error) {
  console.error(error instanceof ExhaustedBudget ? budgetMessage : failure)
  process.exitCode = 1
}
