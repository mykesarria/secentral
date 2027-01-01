import { cp, mkdir, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'

import {
  appSidebarSource,
  dashboardAppSource,
  embeddedWebDirectory,
  generatedPageDefinitions,
  nativeOnlyPageDefinitions,
  promotedPageDefinitions,
  readLegacySources,
  sha256,
  viteIndex,
  vueTemplate,
  webuiDirectory,
} from './source.mjs'

const dashboard = await readLegacySources()
const sourceDirectory = path.join(webuiDirectory, 'src')
const generatedDirectory = path.join(sourceDirectory, 'generated')
const layoutDirectory = path.join(generatedDirectory, 'layout')
const pagesDirectory = path.join(generatedDirectory, 'pages')
const stylesDirectory = path.join(generatedDirectory, 'styles')
const runtimeDirectory = path.join(webuiDirectory, 'public', 'generated')
const vendorSourceDirectory = path.join(webuiDirectory, 'public', 'vendor')
const embeddedVendorDirectory = path.join(embeddedWebDirectory, 'vendor')

function assertOwnedDirectory(directory, expectedRelativePath) {
  const expected = path.join(webuiDirectory, expectedRelativePath)
  if (directory !== expected) {
    throw new Error(`Refusing to replace unexpected generated directory: ${directory}`)
  }
}

assertOwnedDirectory(generatedDirectory, path.join('src', 'generated'))
assertOwnedDirectory(runtimeDirectory, path.join('public', 'generated'))
assertOwnedDirectory(
  embeddedVendorDirectory,
  path.join('..', 'cmd', 'manager', 'web', 'vendor'),
)

await Promise.all([
  rm(generatedDirectory, { recursive: true, force: true }),
  rm(path.join(runtimeDirectory, 'legacy-dashboard.js'), { force: true }),
  rm(path.join(embeddedWebDirectory, 'dashboard.html'), { force: true }),
  rm(embeddedVendorDirectory, { recursive: true, force: true }),
])

await Promise.all([
  mkdir(layoutDirectory, { recursive: true }),
  mkdir(pagesDirectory, { recursive: true }),
  mkdir(stylesDirectory, { recursive: true }),
  mkdir(runtimeDirectory, { recursive: true }),
  mkdir(embeddedWebDirectory, { recursive: true }),
])

await cp(vendorSourceDirectory, embeddedVendorDirectory, { recursive: true })

await Promise.all([
  writeFile(path.join(webuiDirectory, 'index.html'), viteIndex(dashboard.head)),
  writeFile(path.join(stylesDirectory, 'dashboard.css'), dashboard.css),
  writeFile(
    path.join(layoutDirectory, 'LegacySidebar.vue'),
    vueTemplate(dashboard.sidebar),
  ),
  writeFile(
    path.join(layoutDirectory, 'AppSidebar.vue'),
    appSidebarSource(dashboard.sidebar),
  ),
  writeFile(
    path.join(layoutDirectory, 'LegacyTopbar.vue'),
    vueTemplate(dashboard.topbar),
  ),
  writeFile(
    path.join(layoutDirectory, 'LegacyOverlays.vue'),
    vueTemplate(dashboard.overlays),
  ),
])

for (const page of generatedPageDefinitions) {
  const directory = path.join(pagesDirectory, page.directory)
  await mkdir(directory, { recursive: true })
  await writeFile(
    path.join(directory, `${page.component}.vue`),
    vueTemplate(dashboard.pages[page.id]),
  )
}

await writeFile(
  path.join(generatedDirectory, 'DashboardApp.vue'),
  dashboardAppSource(),
)

const manifest = {
  source: 'webui/legacy/dashboard.html',
  source_sha256: dashboard.sourceHash,
  login_source: 'webui/legacy/login.html',
  login_sha256: dashboard.loginHash,
  head_sha256: sha256(dashboard.head),
  normalized_body_sha256: dashboard.normalizedBodyHash,
  css_sha256: sha256(dashboard.css),
  javascript_sha256: sha256(dashboard.script),
  promoted_pages: promotedPageDefinitions.map((page) => page.id),
  native_only_pages: nativeOnlyPageDefinitions.map((page) => page.id),
  pages: Object.fromEntries(
    generatedPageDefinitions.map((page) => [
      page.id,
      sha256(dashboard.pages[page.id]),
    ]),
  ),
}
await writeFile(
  path.join(generatedDirectory, 'parity-manifest.json'),
  `${JSON.stringify(manifest, null, 2)}\n`,
)

console.log(
  `Synchronized ${generatedPageDefinitions.length} legacy Vue views; ${promotedPageDefinitions.length} promoted native views; ${nativeOnlyPageDefinitions.length} native-only view from dashboard ${dashboard.sourceHash.slice(0, 12)}`,
)
