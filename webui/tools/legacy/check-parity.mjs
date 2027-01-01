import { access, readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import vm from 'node:vm'

import {
  appSidebarSource,
  dashboardAppSource,
  composedPageDefinitions,
  embeddedWebDirectory,
  extractVueTemplate,
  generatedPageDefinitions,
  nativeOnlyPageDefinitions,
  promotedPageDefinitions,
  readLegacySources,
  sha256,
  viteIndex,
  webuiDirectory,
} from './source.mjs'

const dashboard = await readLegacySources()
const sourceDirectory = path.join(webuiDirectory, 'src')
const generatedDirectory = path.join(sourceDirectory, 'generated')
const layoutDirectory = path.join(generatedDirectory, 'layout')
const pagesDirectory = path.join(generatedDirectory, 'pages')
const stylesDirectory = path.join(generatedDirectory, 'styles')

if (
  !dashboard.loginSource.includes("window.location.replace('/app/')")
) {
  throw new Error('Login must enter the primary Vue interface at /app/')
}

const generatedPageEntries = await readdir(pagesDirectory, {
  recursive: true,
})
if (
  generatedPageDefinitions.length !== 0 ||
  generatedPageEntries.length !== 0
) {
  throw new Error(
    'All legacy-backed screens must remain promoted; generated pages must stay empty',
  )
}

async function assertFile(pathname, expected, label) {
  const actual = await readFile(pathname, 'utf8')
  if (actual !== expected) {
    throw new Error(
      `${label} diverged from dashboard.html (${sha256(actual).slice(0, 12)} != ${sha256(expected).slice(0, 12)})`,
    )
  }
}

async function assertVueTemplate(pathname, expected, label) {
  const source = await readFile(pathname, 'utf8')
  const actual = extractVueTemplate(source)
  if (actual !== expected) {
    throw new Error(
      `${label} lost or changed markup (${sha256(actual).slice(0, 12)} != ${sha256(expected).slice(0, 12)})`,
    )
  }
}

async function assertMissing(pathname, label) {
  try {
    await access(pathname)
  } catch (error) {
    if (error && error.code === 'ENOENT') return
    throw error
  }
  throw new Error(`${label} should not be generated after native promotion`)
}

function matchingBrace(source, openingIndex) {
  let depth = 0
  for (let index = openingIndex; index < source.length; index++) {
    if (source[index] === '{') depth++
    if (source[index] === '}') depth--
    if (depth === 0) return index
  }
  throw new Error('Unclosed CSS block in promoted page')
}

function normalizeCSS(value) {
  return value
    .replaceAll('"', "'")
    .replace(
      /(?<![\w-])(?:\d+\.\d+|\.\d+)/g,
      (number) => {
        const normalized = String(Number(number))
        return normalized.startsWith('0.')
          ? normalized.slice(1)
          : normalized
      },
    )
    .replace(/\s+/g, '')
    .replace(/;$/, '')
}

function cssRules(source, context = '') {
  const cleanSource = source.replace(/\/\*[\s\S]*?\*\//g, '')
  const rules = []
  let cursor = 0

  while (cursor < cleanSource.length) {
    while (
      cursor < cleanSource.length &&
      (/\s/.test(cleanSource[cursor]) || cleanSource[cursor] === ';')
    ) {
      cursor++
    }
    const openingIndex = cleanSource.indexOf('{', cursor)
    if (openingIndex < 0) break
    const header = cleanSource.slice(cursor, openingIndex).trim()
    const closingIndex = matchingBrace(cleanSource, openingIndex)
    const body = cleanSource.slice(openingIndex + 1, closingIndex)

    if (header.startsWith('@media')) {
      rules.push(
        ...cssRules(body, `${context}${normalizeCSS(header)}|`),
      )
    } else {
      rules.push(`${context}${normalizeCSS(header)}\0${normalizeCSS(body)}`)
    }
    cursor = closingIndex + 1
  }

  return rules
}

function assertCSSRulesPreserved(legacyCSS, nativeCSS, label) {
  const remaining = cssRules(nativeCSS)
  for (const expectedRule of cssRules(legacyCSS)) {
    const index = remaining.indexOf(expectedRule)
    if (index < 0) {
      const [selector] = expectedRule.split('\0')
      throw new Error(`${label} lost or changed CSS rule ${selector}`)
    }
    remaining.splice(index, 1)
  }
}

function staticIDList(markup) {
  return [...markup.matchAll(/\bid=(?:"([^"]+)"|'([^']+)')/g)].map(
    (match) => match[1] ?? match[2],
  )
}

function staticIDs(markup) {
  return new Set(staticIDList(markup))
}

await assertFile(
  path.join(webuiDirectory, 'index.html'),
  viteIndex(dashboard.head),
  'Dashboard document head',
)
await assertFile(
  path.join(stylesDirectory, 'dashboard.css'),
  dashboard.css,
  'Dashboard CSS',
)
await assertVueTemplate(
  path.join(layoutDirectory, 'LegacySidebar.vue'),
  dashboard.sidebar,
  'Sidebar',
)
await assertFile(
  path.join(layoutDirectory, 'AppSidebar.vue'),
  appSidebarSource(dashboard.sidebar),
  'Vue app sidebar composition',
)
const appSidebar = appSidebarSource(dashboard.sidebar)
const tetragonNavPosition = appSidebar.indexOf('<TetragonNavItem />')
const networkNavPosition = appSidebar.indexOf('<NetworkNavItem />')
const systemNavPosition = appSidebar.indexOf('data-page="system"')
if (
  tetragonNavPosition < 0 ||
  networkNavPosition <= tetragonNavPosition ||
  systemNavPosition <= networkNavPosition
) {
  throw new Error(
    'Network navigation must remain immediately below Tetragon and above Config',
  )
}
await assertVueTemplate(
  path.join(layoutDirectory, 'LegacyTopbar.vue'),
  dashboard.topbar,
  'Topbar',
)
await assertVueTemplate(
  path.join(layoutDirectory, 'LegacyOverlays.vue'),
  dashboard.overlays,
  'Global overlays',
)

for (const page of generatedPageDefinitions) {
  await assertVueTemplate(
    path.join(pagesDirectory, page.directory, `${page.component}.vue`),
    dashboard.pages[page.id],
    `Page ${page.id}`,
  )
}

for (const page of promotedPageDefinitions) {
  await assertMissing(
    path.join(pagesDirectory, page.directory, `${page.component}.vue`),
    `Legacy copy of native page ${page.id}`,
  )
  const nativeSourceFiles =
    page.nativeSourceFiles ?? [`${page.component}.vue`]
  const nativeSources = await Promise.all(
    nativeSourceFiles.map((relativePath) =>
      readFile(
        path.join(
          sourceDirectory,
          'features',
          page.directory,
          relativePath,
        ),
        'utf8',
      ),
    ),
  )
  const mainSource = nativeSources[0]
  const source = nativeSources.join('\n')
  if (!mainSource.includes(`id="page-${page.id}"`)) {
    throw new Error(`Native page ${page.id} lost its navigation root id`)
  }
  const nativeIDList = staticIDList(source)
  const nativeIDs = new Set(nativeIDList)
  if (nativeIDs.size !== nativeIDList.length) {
    throw new Error(`Native page ${page.id} contains duplicate static DOM ids`)
  }
  const promotedMarkup =
    dashboard.promotedMarkup[page.id] ?? dashboard.pages[page.id]
  for (const legacyID of staticIDs(promotedMarkup)) {
    if (!nativeIDs.has(legacyID)) {
      throw new Error(`Native page ${page.id} lost DOM id ${legacyID}`)
    }
  }
  if (/\bon(?:click|change|input)=/i.test(source)) {
    throw new Error(`Native page ${page.id} still contains inline handlers`)
  }
  if (
    page.status &&
    !mainSource.includes(`data-feature-status="${page.status}"`)
  ) {
    throw new Error(
      `Native page ${page.id} lost its ${page.status} status marker`,
    )
  }
  if (
    page.status === 'mockup' &&
    /\b(?:fetch|apiFetch)\s*\(|\bXMLHttpRequest\b|\bEventSource\b|\bWebSocket\b/.test(
      source,
    )
  ) {
    throw new Error(
      `Native mockup ${page.id} must not call an unavailable service`,
    )
  }
  if (page.legacyCSSParity !== false) {
    const legacyCSS = dashboard.promotedCSS[page.id]
    if (!legacyCSS) {
      throw new Error(`Native page ${page.id} has no legacy CSS parity source`)
    }
    const nativeCSS = await readFile(
      path.join(
        sourceDirectory,
        'features',
        page.directory,
        `${page.directory}.css`,
      ),
      'utf8',
    )
    assertCSSRulesPreserved(
      legacyCSS,
      nativeCSS,
      `Native page ${page.id}`,
    )
  }
  for (const range of page.legacyScriptRanges ?? []) {
    if (dashboard.script.includes(range.start)) {
      throw new Error(
        `Classic runtime still contains native page ${page.id} marker ${range.start}`,
      )
    }
  }
  for (const snippet of page.legacyScriptSnippets ?? []) {
    if (dashboard.script.includes(snippet)) {
      throw new Error(
        `Classic runtime still contains native page ${page.id} snippet`,
      )
    }
  }
  for (const snippet of page.runtimeCompatibilitySnippets ?? []) {
    if (!dashboard.script.includes(snippet)) {
      throw new Error(
        `Classic runtime lost compatibility bridge for native page ${page.id}`,
      )
    }
  }
}

const connectionsSource = await readFile(
  path.join(
    sourceDirectory,
    'features',
    'connections',
    'ConnectionsView.vue',
  ),
  'utf8',
)
if (
  /<select\b/i.test(connectionsSource) ||
  /type="datetime-local"/i.test(connectionsSource)
) {
  throw new Error(
    'Connections must use project-themed Vue controls instead of browser-native select or datetime-local',
  )
}
for (const component of ['UiSelect', 'UiDateTimePicker']) {
  if (!connectionsSource.includes(`<${component}`)) {
    throw new Error(`Connections lost its themed ${component} control`)
  }
}

const featureDirectory = path.join(sourceDirectory, 'features')
const featureEntries = await readdir(featureDirectory, { recursive: true })
const featureSourceFiles = featureEntries.filter(
  (entry) => entry.endsWith('.vue') || entry.endsWith('.ts'),
)
const featureSources = await Promise.all(
  featureSourceFiles.map(async (entry) => ({
    entry,
    source: await readFile(path.join(featureDirectory, entry), 'utf8'),
  })),
)

for (const { entry, source } of featureSources) {
  if (/<select\b/i.test(source)) {
    throw new Error(
      `${entry} must use UiSelect instead of a browser-native select`,
    )
  }
  if (
    /<input\b[^>]*\btype=(?:"(?:date|time|datetime-local|month|week|color)"|'(?:date|time|datetime-local|month|week|color)')/i.test(
      source,
    )
  ) {
    throw new Error(
      `${entry} contains a browser-native picker instead of a SECENTRAL control`,
    )
  }
  if (/<dialog\b|\bpopover(?:target)?=/i.test(source)) {
    throw new Error(
      `${entry} contains a browser-native floating dialog or popover`,
    )
  }
  if (
    /\b(?:window\.)?(?:alert|confirm|prompt)\s*\(/.test(source)
  ) {
    throw new Error(
      `${entry} contains a browser-native alert, confirm or prompt`,
    )
  }
}

for (const page of nativeOnlyPageDefinitions) {
  const nativeSourceFiles =
    page.nativeSourceFiles ?? [`${page.component}.vue`]
  const nativeSources = await Promise.all(
    nativeSourceFiles.map((relativePath) =>
      readFile(
        path.join(
          sourceDirectory,
          'features',
          page.directory,
          relativePath,
        ),
        'utf8',
      ),
    ),
  )
  const mainSource = nativeSources[0]
  const source = nativeSources.join('\n')
  const navSourceIndex = nativeSourceFiles.indexOf(
    `${page.navComponent}.vue`,
  )
  const navSource =
    navSourceIndex >= 0 ? nativeSources[navSourceIndex] : ''
  if (!mainSource.includes(`id="page-${page.id}"`)) {
    throw new Error(`Native-only page ${page.id} lost its navigation root id`)
  }
  if (!source.includes(`data-page="${page.id}"`)) {
    throw new Error(`Native-only page ${page.id} lost its sidebar navigation item`)
  }
  if (/<Teleport\b/.test(navSource)) {
    throw new Error(
      `Native-only navigation ${page.id} cannot Teleport into a sidebar mounted by the same Vue tree`,
    )
  }
  const generatedSidebar = appSidebarSource(dashboard.sidebar)
  const anchorPosition = generatedSidebar.indexOf(
    `data-page="${page.insertAfter}"`,
  )
  const navPosition = generatedSidebar.indexOf(`<${page.navComponent} />`)
  const nextLegacyPosition = generatedSidebar.indexOf(
    `data-page="${page.navInsertBefore}"`,
    navPosition,
  )
  if (
    anchorPosition < 0 ||
    navPosition < anchorPosition ||
    nextLegacyPosition < navPosition
  ) {
    throw new Error(
      `Native-only page ${page.id} is not inserted after ${page.insertAfter} in the sidebar`,
    )
  }
  const nativeIDList = staticIDList(source)
  if (new Set(nativeIDList).size !== nativeIDList.length) {
    throw new Error(`Native-only page ${page.id} contains duplicate static DOM ids`)
  }
  if (/\bon(?:click|change|input)=/i.test(source)) {
    throw new Error(`Native-only page ${page.id} contains inline handlers`)
  }
  if (page.status === 'mockup') {
    if (!mainSource.includes('data-feature-status="mockup"')) {
      throw new Error(
        `Native-only mockup ${page.id} lost its explicit status marker`,
      )
    }
    if (
      /\bfetch\s*\(|\bXMLHttpRequest\b|\bEventSource\b|\bWebSocket\b/.test(
        source,
      )
    ) {
      throw new Error(
        `Native-only mockup ${page.id} must not call an unavailable service`,
      )
    }
  }
  if (
    dashboard.source.includes(`id="page-${page.id}"`) ||
    dashboard.source.includes(`data-page="${page.id}"`)
  ) {
    throw new Error(
      `Native-only page ${page.id} leaked into the preserved fallback`,
    )
  }
  // The Vue application shell owns navigation and titles for native-only
  // pages. The preserved runtime must not recreate the former pageTitles
  // compatibility bridge.
}

for (const page of nativeOnlyPageDefinitions) {
  const insertionIndex = composedPageDefinitions.findIndex(
    (candidate) => candidate.id === page.id,
  )
  const anchorIndex = composedPageDefinitions.findIndex(
    (candidate) => candidate.id === page.insertAfter,
  )
  if (anchorIndex < 0 || insertionIndex !== anchorIndex + 1) {
    throw new Error(
      `Native-only page ${page.id} is not composed immediately after ${page.insertAfter}`,
    )
  }
}

await assertFile(
  path.join(generatedDirectory, 'DashboardApp.vue'),
  dashboardAppSource(),
  'Dashboard Vue composition',
)

if (/function\s+navigate\s*\(|querySelectorAll\('\.nav-item-slim\[data-page\]'/u.test(dashboard.script)) {
  throw new Error('Classic runtime must not own application navigation')
}

new vm.Script(dashboard.script, { filename: 'legacy-dashboard.js' })

const manifest = JSON.parse(
  await readFile(path.join(generatedDirectory, 'parity-manifest.json'), 'utf8'),
)
const expectedManifest = {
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
if (JSON.stringify(manifest) !== JSON.stringify(expectedManifest)) {
  throw new Error('Parity manifest does not describe the current dashboard source')
}

console.log(
  `Parity verified: login, ${generatedPageDefinitions.length} legacy pages, ${promotedPageDefinitions.length} promoted native pages, ${nativeOnlyPageDefinitions.length} native-only page, CSS, JavaScript, sidebar, topbar and overlays`,
)
