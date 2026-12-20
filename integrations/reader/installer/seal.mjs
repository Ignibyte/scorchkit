// The publisher retains no private signing key. Convey the verification key independently.
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { readFile, writeFile, readdir } from 'node:fs/promises'
import { basename, join } from 'node:path'

const [, , root, source] = process.argv
const files = {}
const names = [...(await readdir(root)).filter(n => n !== 'skills'),
  ...(await readdir(join(root, 'skills'))).map(n => 'skills/' + n)]
for (const name of names.sort()) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(join(root, name))) hash.update(chunk)
  files[name] = hash.digest('hex')
}
const data = Buffer.from(JSON.stringify({
  schema: 1, version: basename(root), source, platform: 'macOS-15-arm64', host: '19.8.4', files,
}) + '\n')
const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const sig = sign(null, data, privateKey)
const options = { flag: 'wx', mode: 0o400 }
await writeFile(join(root, 'manifest.json'), data, options)
await writeFile(join(root, 'manifest.sig'), sig, options)
if (!verify(null, await readFile(join(root, 'manifest.json')), publicKey,
  await readFile(join(root, 'manifest.sig')))) throw new Error('Signature readback failed')
console.log(Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64'))
