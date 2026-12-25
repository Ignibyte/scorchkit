import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createReadStream, lstatSync, readFileSync, realpathSync } from 'node:fs'
import { resolve, join } from 'node:path'

export const root = import.meta.dirname
export const version = '19.8.4'
const pins = {
  'darwin-arm64': 'cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8',
}
export const platform = process.platform + '-' + process.arch
export const roles = {
  MANAGER: 'manage-review',
  TENANT: 'review-tenancy',
  SESSION: 'review-session',
  AUDIT: 'review-audit',
  BUILD: 'review-build',
  CLOSE: 'review-close',
}
export const controls = ['TENANT', 'SESSION', 'AUDIT', 'BUILD'] as const
export function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}
export const sha = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex')
export function read(path: string, limit = 524288) {
  const info = lstatSync(path)
  check(
    info.isFile() && info.uid === process.getuid!() && !(info.mode & 0o077) && info.size <= limit,
    'invalid local file',
  )
  return readFileSync(path, 'utf8')
}
export function privateDir(dir: string) {
  const info = lstatSync(dir)
  check(
    info.isDirectory() &&
      info.uid === process.getuid!() &&
      !(info.mode & 0o077) &&
      realpathSync(dir) === resolve(dir),
    'use a private canonical directory',
  )
}
export async function binary(path: string) {
  const hash = createHash('sha256')
  const info = lstatSync(path)
  check(
    info.isFile() &&
      info.uid === process.getuid!() &&
      info.size <= 1073741824 &&
      !(info.mode & 0o077) &&
      info.mode & 0o111,
    'invalid executable permissions',
  )
  for await (const chunk of createReadStream(path)) hash.update(chunk)
  return hash.digest('hex')
}
export async function qualify(path: string) {
  check((await binary(path)) === pins[platform], 'unqualified OMP binary')
}
export const assets = [
  'extension.ts',
  'launch.ts',
  'protocol.ts',
  'review.ts',
  'release.ts',
  'provider.ts',
  'observability.ts',
  'package.json',
  'panel.json',
  'saved.json',
  ...Object.keys(roles).map((r) => r + '.md'),
]
export function inventory(dir: string) {
  return sha(JSON.stringify(assets.map((name) => [name, sha(read(join(dir, name)))])))
}

// The TUI needs only the local Unix socket. Workers may contact one local port.
export function isolated(port?: number) {
  check(platform === 'darwin-arm64', 'unqualified platform')
  const allow = port ? '(allow network-outbound (remote ip "localhost:' + port + '"))' : ''
  return [
    '/usr/bin/sandbox-exec',
    '-p',
    '(version 1)(allow default)(deny network-outbound)' +
      allow +
      '(allow network-outbound (remote unix-socket))',
    join(root, 'omp'),
  ]
}

function reader(dir: string, args: string[], input = '') {
  const result = execFileSync(join(dir, 'scorchkit'), args, {
    input,
    cwd: dir,
    timeout: 8000,
    killSignal: 'SIGKILL',
    maxBuffer: 524288,
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'ignore'],
    env: { HOME: dir, PATH: '/usr/bin:/bin' },
  })
  return JSON.parse(result)
}
export function manifest(dir: string) {
  const { manifest, manifest_id } = reader(dir, ['review-host', '--manifest'])
  for (const [role, name] of Object.entries(roles)) {
    check(
      manifest.files['.agents/skills/scorchkit-' + name + '/SKILL.md'] === sha(read(join(dir, role + '.md'))),
      'skill drift',
    )
  }
  return manifest_id
}
export function replay(request) {
  check(request.fixture === true, 'synthetic only')
  return reader(root, ['review-controls', '--fixture'], JSON.stringify(request))
}
export async function verify(pin: string) {
  privateDir(root)
  privateDir(join(root, 'rounds'))
  const file = read(join(root, 'release.json'))
  check(sha(file) === pin, 'unapproved release')
  const release = JSON.parse(file)
  check(release.files === inventory(root), 'package drift')
  await qualify(join(root, 'omp'))
  check(release.engine === (await binary(join(root, 'scorchkit'))), 'engine drift')
  check(release.manifest === manifest(root), 'manifest drift')
  return release
}
