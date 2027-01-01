import { readdir, readFile, stat } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webuiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const appRoot = path.resolve(webuiRoot, '../cmd/manager/web/app')
const assetsRoot = path.join(appRoot, 'assets')
const referencePattern = /(?:from|import\()\s*["'](\.\/[^"']+)["']/g
const errors = []

for (const name of await readdir(assetsRoot)) {
  if (!name.endsWith('.js')) continue
  const sourcePath = path.join(assetsRoot, name)
  const source = await readFile(sourcePath, 'utf8')
  for (const match of source.matchAll(referencePattern)) {
    const specifier = match[1].split(/[?#]/, 1)[0]
    const target = path.resolve(path.dirname(sourcePath), specifier)
    if (!target.startsWith(assetsRoot + path.sep)) {
      errors.push(`${name}: reference escapes assets directory: ${match[1]}`)
      continue
    }
    try {
      const info = await stat(target)
      if (!info.isFile()) errors.push(`${name}: target is not a file: ${match[1]}`)
    } catch {
      errors.push(`${name}: missing module ${match[1]}`)
    }
  }
}

if (errors.length) {
  console.error(`Frontend asset graph is incomplete:\n${errors.map((error) => `- ${error}`).join('\n')}`)
  process.exit(1)
}
console.log('Frontend asset graph is complete.')
