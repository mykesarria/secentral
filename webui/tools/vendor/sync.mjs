import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url))
const webuiDirectory = path.resolve(scriptDirectory, '..', '..')
const modulesDirectory = path.join(webuiDirectory, 'node_modules')
const vendorDirectory = path.join(webuiDirectory, 'public', 'vendor')
const fontsDirectory = path.join(vendorDirectory, 'fonts')
const licensesDirectory = path.join(vendorDirectory, 'licenses')

if (!vendorDirectory.endsWith(path.join('webui', 'public', 'vendor'))) {
  throw new Error(`Refusing to replace unexpected vendor directory: ${vendorDirectory}`)
}

const fontDefinitions = [
  {
    family: 'Open Sans',
    packageName: 'open-sans',
    weights: [300, 400, 500, 600],
    latinExtRange:
      'U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF',
    latinRange:
      'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD',
  },
  {
    family: 'Inter',
    packageName: 'inter',
    weights: [400, 500, 600, 700],
    latinExtRange:
      'U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF',
    latinRange:
      'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD',
  },
  {
    family: 'JetBrains Mono',
    packageName: 'jetbrains-mono',
    weights: [400, 500],
    latinExtRange:
      'U+0100-02AF,U+0304,U+0308,U+0329,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF',
    latinRange:
      'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+2074,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD',
  },
]

await rm(vendorDirectory, { recursive: true, force: true })
await Promise.all([
  mkdir(fontsDirectory, { recursive: true }),
  mkdir(licensesDirectory, { recursive: true }),
])

const copies = [
  [
    path.join(modulesDirectory, 'chart.js', 'dist', 'chart.umd.js'),
    path.join(vendorDirectory, 'chart.umd.js'),
  ],
  [
    path.join(modulesDirectory, 'lucide', 'dist', 'umd', 'lucide.min.js'),
    path.join(vendorDirectory, 'lucide.min.js'),
  ],
  [
    path.join(modulesDirectory, 'chart.js', 'LICENSE.md'),
    path.join(licensesDirectory, 'Chart.js-LICENSE.md'),
  ],
  [
    path.join(modulesDirectory, 'lucide', 'LICENSE'),
    path.join(licensesDirectory, 'Lucide-LICENSE'),
  ],
]

const fontCSS = []
for (const definition of fontDefinitions) {
  const { family, packageName, weights, latinExtRange, latinRange } = definition
  copies.push([
    path.join(modulesDirectory, '@fontsource', packageName, 'LICENSE'),
    path.join(licensesDirectory, `${packageName}-LICENSE`),
  ])
  for (const weight of weights) {
    for (const [subset, unicodeRange] of [
      ['latin-ext', latinExtRange],
      ['latin', latinRange],
    ]) {
      const filename = `${packageName}-${subset}-${weight}-normal.woff2`
      copies.push([
        path.join(
          modulesDirectory,
          '@fontsource',
          packageName,
          'files',
          filename,
        ),
        path.join(fontsDirectory, filename),
      ])
      fontCSS.push(`@font-face {
  font-family: '${family}';
  font-style: normal;
  font-display: swap;
  font-weight: ${weight};
  src: url('./fonts/${filename}') format('woff2');
  unicode-range: ${unicodeRange};
}`)
    }
  }
}

await Promise.all(copies.map(([source, destination]) => copyFile(source, destination)))
await writeFile(
  path.join(vendorDirectory, 'fonts.css'),
  `/* Generated from pinned @fontsource packages. No browser network access. */\n${fontCSS.join('\n\n')}\n`,
)

const { dependencies: pinnedDependencies } = JSON.parse(
  await readFile(path.join(webuiDirectory, 'package.json'), 'utf8'),
)

const manifest = {
  runtime_policy: 'local-only',
  dependencies: Object.fromEntries(
    [
      'chart.js',
      'lucide',
      '@fontsource/open-sans',
      '@fontsource/inter',
      '@fontsource/jetbrains-mono',
    ].map((name) => [name, pinnedDependencies[name]]),
  ),
  files: {},
}
for (const [, destination] of copies) {
  const relative = path.relative(vendorDirectory, destination)
  const bytes = await readFile(destination)
  manifest.files[relative] = createHash('sha256').update(bytes).digest('hex')
}

await writeFile(
  path.join(vendorDirectory, 'manifest.json'),
  `${JSON.stringify(manifest, null, 2)}\n`,
)
console.log(
  `Synchronized ${copies.length} pinned local runtime resources; no CDN required`,
)
