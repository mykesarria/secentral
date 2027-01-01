import { readFile, readdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url))
const webuiDirectory = path.resolve(scriptDirectory, '..', '..')
const projectDirectory = path.resolve(webuiDirectory, '..')

const roots = [
  path.join(webuiDirectory, 'index.html'),
  path.join(webuiDirectory, 'legacy'),
  path.join(webuiDirectory, 'src'),
  path.join(projectDirectory, 'cmd', 'manager', 'web'),
]

const checks = [
  {
    label: 'external HTML resource',
    pattern:
      /<(?:a|audio|embed|form|iframe|img|link|object|script|source|track|video)\b[^>]*(?:action|href|poster|src)\s*=\s*["'](?:https?:)?\/\//gi,
  },
  {
    label: 'external CSS resource',
    pattern: /(?:@import\s+|url\(\s*)["']?(?:https?:)?\/\//gi,
  },
  {
    label: 'external JavaScript connection',
    pattern:
      /(?:fetch|EventSource|WebSocket|Worker)\s*\(\s*["'`](?:https?:)?\/\//gi,
  },
]

const textExtensions = new Set(['.css', '.html', '.js', '.mjs', '.ts', '.vue'])

async function filesUnder(target) {
  const extension = path.extname(target)
  if (extension) return [target]
  const entries = await readdir(target, { recursive: true, withFileTypes: true })
  return entries
    .filter((entry) => entry.isFile())
    .map((entry) => path.join(entry.parentPath, entry.name))
    .filter((filename) => textExtensions.has(path.extname(filename)))
}

const violations = []
for (const root of roots) {
  for (const filename of await filesUnder(root)) {
    const source = await readFile(filename, 'utf8')
    for (const check of checks) {
      check.pattern.lastIndex = 0
      for (const match of source.matchAll(check.pattern)) {
        const line = source.slice(0, match.index).split('\n').length
        violations.push(
          `${path.relative(projectDirectory, filename)}:${line}: ${check.label}: ${match[0]}`,
        )
      }
    }
  }
}

if (violations.length > 0) {
  throw new Error(
    `SECENTRAL Web UI must be local-only. Runtime violations:\n${violations.join('\n')}`,
  )
}

console.log('Local-only runtime verified: no external browser resources or connections')
