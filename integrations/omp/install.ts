// Only the explicitly supplied binaries and the reviewed release files are packaged.
import {
  copyFileSync,
  chmodSync,
  mkdirSync,
  writeFileSync,
  constants,
  renameSync,
  mkdtempSync,
  existsSync,
  lstatSync,
  rmSync,
} from 'node:fs'
import { resolve, join, dirname } from 'node:path'
import {
  root,
  assets,
  roles,
  binary,
  qualify,
  inventory,
  check,
  privateDir,
  sha,
  manifest,
} from './release.ts'

const [dest, omp, engine, expectedEngine] = process.argv.slice(2)
check(dest && omp && engine && expectedEngine, 'usage: node install.ts DEST OMP SCORCHKIT ENGINE_SHA256')
const target = resolve(dest)
privateDir(dirname(target))
check(!existsSync(target), 'choose a fresh destination')
check(Number(process.versions.node.split('.')[0]) >= 24, 'Node 24 required')
for (const file of [omp, engine]) {
  const info = lstatSync(file)
  check(info.isFile() && info.size <= 1073741824, 'expected a bounded binary')
}
const stage = mkdtempSync(target + '.stage-')
try {
  const repo = resolve(root, '../..')
  const sources = {
    'panel.json': 'tests/fixtures/controls/panel.json',
    'saved.json': 'tests/fixtures/reviews/daybreak.json',
    ...Object.fromEntries(
      Object.entries(roles).map(([key, value]) => [
        key + '.md',
        '.agents/skills/scorchkit-' + value + '/SKILL.md',
      ]),
    ),
  }
  for (const name of assets) {
    const source = Object.hasOwn(sources, name) ? join(repo, sources[name]) : join(root, name)
    const info = lstatSync(source)
    check(info.isFile() && info.size <= 524288, 'invalid asset')
    copyFileSync(source, join(stage, name), constants.COPYFILE_EXCL)
    chmodSync(join(stage, name), 0o600)
  }
  for (const [name, src] of [
    ['omp', omp],
    ['scorchkit', engine],
  ]) {
    const path = join(stage, name)
    copyFileSync(src, path, constants.COPYFILE_EXCL)
    chmodSync(path, 0o500)
  }
  await qualify(join(stage, 'omp'))
  const enginePin = await binary(join(stage, 'scorchkit'))
  check(enginePin === expectedEngine, 'engine digest mismatch')
  const release = {
    schema: 'scorchkit.omp-release/v1',
    manifest: manifest(stage),
    files: inventory(stage),
    engine: enginePin,
  }
  writeFileSync(join(stage, 'release.json'), JSON.stringify(release), { mode: 0o600, flag: 'wx' })
  mkdirSync(join(stage, 'rounds'), { mode: 0o700 })
  writeFileSync(join(stage, 'rounds', '.lock'), '', { mode: 0o600, flag: 'wx' })
  renameSync(stage, target)
  console.log(sha(JSON.stringify(release)))
} finally {
  rmSync(stage, { force: true, recursive: true })
}
