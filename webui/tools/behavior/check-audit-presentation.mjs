import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const webuiRoot = path.resolve(directory, '../..')
const assetsRoot = path.resolve(webuiRoot, '../cmd/manager/web/app/assets')

const sourceCheck = spawnSync(
  process.execPath,
  [path.join(directory, 'check-audit-presentation-source.mjs')],
  { stdio: 'inherit', env: process.env },
)
assert.equal(sourceCheck.status, 0, 'audit presentation source behavior check failed')

const chunks = (await readdir(assetsRoot)).filter((name) => /^LogsView-.*\.js$/.test(name))
assert.equal(chunks.length, 1, 'expected exactly one compiled Audit chunk')
const compiled = await readFile(path.join(assetsRoot, chunks[0]), 'utf8')
for (const marker of [
  'Visão geral da Auditoria atualizada',
  'Lista de conexões atualizada',
  'Registro original',
  'Atualização privilegiada das assinaturas',
]) {
  assert.ok(compiled.includes(marker), `compiled Audit presentation marker missing: ${marker}`)
}
console.log('Audit compiled presentation contract verified')
