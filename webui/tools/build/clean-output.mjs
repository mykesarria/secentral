import { rm } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url))
const webuiDirectory = path.resolve(scriptDirectory, '..', '..')
const projectDirectory = path.resolve(webuiDirectory, '..')
const outputDirectory = path.join(projectDirectory, 'cmd', 'manager', 'web', 'app')
const expectedSuffix = path.join('cmd', 'manager', 'web', 'app')

if (!outputDirectory.endsWith(expectedSuffix)) {
  throw new Error(`Refusing to clean unexpected build directory: ${outputDirectory}`)
}

await rm(outputDirectory, { recursive: true, force: true })
console.log('Cleaned previous Vue production assets')
