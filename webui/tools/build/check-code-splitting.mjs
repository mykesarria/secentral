import { readFile, readdir, stat } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url))
const webuiDirectory = path.resolve(scriptDirectory, '..', '..')
const outputDirectory = path.resolve(webuiDirectory, '..', 'cmd', 'manager', 'web', 'app')
const assetsDirectory = path.join(outputDirectory, 'assets')

const expectedChunks = [
  'DashboardView-',
  'FirewallView-',
  'NatView-',
  'ConnectionsView-',
  'DnsView-',
  'IdsIpsView-',
  'SecurityView-',
  'NetworkView-',
  'SettingsView-',
  'LogsView-',
]

const files = await readdir(assetsDirectory)
for (const prefix of expectedChunks) {
  if (!files.some((file) => file.startsWith(prefix) && file.endsWith('.js'))) {
    throw new Error(`Missing asynchronous page chunk: ${prefix}*.js`)
  }
}

const html = await readFile(path.join(outputDirectory, 'index.html'), 'utf8')
const entryMatch = /<script[^>]+src="\/app\/assets\/([^"]+\.js)"/u.exec(html)
if (!entryMatch) throw new Error('Unable to locate the application entry chunk')

const entryFile = entryMatch[1]
const entrySize = (await stat(path.join(assetsDirectory, entryFile))).size
const maximumEntryBytes = 250 * 1024
if (entrySize > maximumEntryBytes) {
  throw new Error(
    `Application entry chunk is ${(entrySize / 1024).toFixed(1)} KB; expected at most 250 KB`,
  )
}

for (const prefix of expectedChunks) {
  if (html.includes(prefix)) {
    throw new Error(`Page chunk ${prefix} is eagerly referenced by index.html`)
  }
}

console.log(
  `Async page loading verified: ${expectedChunks.length} page chunks; entry ${(entrySize / 1024).toFixed(1)} KB`,
)
