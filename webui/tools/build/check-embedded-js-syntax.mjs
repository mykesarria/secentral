import { readdir, readFile } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webuiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const assetsRoot = path.resolve(webuiRoot, '../cmd/manager/web/app/assets')
const modules = (await readdir(assetsRoot))
  .filter((name) => name.endsWith('.js'))
  .sort()

if (!modules.length) {
  console.error('No embedded JavaScript modules were found.')
  process.exit(1)
}

const errors = []
for (const name of modules) {
  const source = await readFile(path.join(assetsRoot, name), 'utf8')
  // `node --check file.js` can select CommonJS/ESM differently depending on the
  // surrounding package metadata. Feeding the source explicitly as an ES module
  // makes this check match how the browser parses Vite chunks.
  const result = spawnSync(process.execPath, ['--input-type=module', '--check'], {
    input: source,
    encoding: 'utf8',
  })
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || 'syntax check failed').trim()
    errors.push(`${name}:\n${detail}`)
  }
}

if (errors.length) {
  console.error(`Embedded JavaScript syntax errors:\n${errors.join('\n\n')}`)
  process.exit(1)
}

console.log(`Embedded JavaScript syntax is valid (${modules.length} modules).`)
