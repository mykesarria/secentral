import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const webuiRoot = path.resolve(directory, '../..')
const assetsRoot = path.resolve(webuiRoot, '../cmd/manager/web/app/assets')

// Execute the real TypeScript normalizer instead of scraping minified function
// names from the Vite output. The child transpiles it with the pinned project
// TypeScript compiler, so this works even when Node was built without its
// optional type-stripping feature.
const sourceCheck = spawnSync(
  process.execPath,
  [path.join(directory, 'check-connections-identity-source.mjs')],
  { stdio: 'inherit', env: process.env },
)
assert.equal(sourceCheck.status, 0, 'connection identity source behavior check failed')

// Independently ensure the deployed Connections chunk still contains the
// identity model. Exact minified symbol names are deliberately not asserted:
// Vite/esbuild may rename them on every clean build.
const chunks = (await readdir(assetsRoot)).filter((name) => /^ConnectionsView-.*\.js$/.test(name))
assert.equal(chunks.length, 1, 'expected exactly one compiled Connections chunk')
const compiled = await readFile(path.join(assetsRoot, chunks[0]), 'utf8')
for (const marker of [
  'remote_host_source',
  'remote_host_confidence',
  'localhost.localdomain',
  'Lease DHCP',
  'PTR reverso',
  'Destino remoto',
  'Identidade / serviço',
  'Sem identidade associada',
  'RemoteHost',
  'ProcessName',
]) {
  assert.ok(compiled.includes(marker), `compiled Connections identity marker missing: ${marker}`)
}
for (const forbidden of ['Dispositivo remoto', 'Domínio / serviço']) {
  assert.ok(!compiled.includes(forbidden), `compiled Connections regression marker returned: ${forbidden}`)
}

console.log('Connections compiled identity contract verified without minified-symbol coupling')
