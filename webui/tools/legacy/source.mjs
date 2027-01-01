import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url))

export const webuiDirectory = path.resolve(scriptDirectory, '..', '..')
export const projectDirectory = path.resolve(webuiDirectory, '..')
export const legacyDirectory = path.join(webuiDirectory, 'legacy')
export const dashboardPath = path.join(legacyDirectory, 'dashboard.html')
export const loginPath = path.join(legacyDirectory, 'login.html')
export const embeddedWebDirectory = path.join(
  projectDirectory,
  'cmd',
  'manager',
  'web',
)

export const pageDefinitions = [
  {
    id: 'dashboard',
    directory: 'dashboard',
    component: 'DashboardView',
    nativeImport: '@/features/dashboard/DashboardView.vue',
    nativeSourceFiles: [
      'DashboardView.vue',
      'components/DashboardServicesCard.vue',
      'components/DashboardUpdatesCard.vue',
      'components/DashboardUpdatesModal.vue',
    ],
    ownedOverlayIDs: [{ tag: 'div', id: 'updates-modal' }],
    legacyCSSParity: false,
    legacyScriptRanges: [
      {
        start: '/* ─── Clock (Synchronized with Server)',
        end: '/* ─── Toast',
      },
      {
        start: '/* ─── Dashboard live data',
        end: 'function rnd',
      },
      {
        start: 'function setGauge',
        end: '/* ─── Firewall rules',
      },
      {
        start: '// --- Updates System JS ---',
        end: '// Initial fetch on load',
      },
    ],
    legacyScriptSnippets: [
      '// Initial fetch on load\nsetTimeout(() => fetchUpdates(false), 500);\n',
    ],
  },
  {
    id: 'firewall',
    directory: 'firewall',
    component: 'FirewallView',
    nativeImport: '@/features/firewall/FirewallView.vue',
    ownedOverlayIDs: [{ tag: 'div', id: 'rule-modal' }],
    legacyScriptRanges: [
      {
        start: '/* ─── Firewall rules',
        end: '// ── NAT (Port Forward)',
      },
      {
        start: 'function refreshFWView()',
        end: '/* ─── Connections (Live Traffic)',
      },
    ],
    legacyScriptSnippets: [
      'const editingRule = { id: null };\n',
      "  if (page === 'firewall')  loadFwRules();\n",
    ],
  },
  {
    id: 'nat',
    directory: 'nat',
    component: 'NatView',
    nativeImport: '@/features/nat/NatView.vue',
    ownedOverlayIDs: [{ tag: 'div', id: 'nat-modal' }],
    legacyScriptRanges: [
      {
        start: '// ── NAT (Port Forward)',
        end: 'function refreshFWView()',
      },
    ],
    legacyScriptSnippets: [
      "  if (page === 'nat')       loadNATRules();\n",
    ],
  },
  {
    id: 'idsips',
    directory: 'ids-ips',
    component: 'IdsIpsView',
    nativeImport: '@/features/ids-ips/IdsIpsView.vue',
    nativeSourceFiles: [
      'IdsIpsView.vue',
      'useIdsIps.ts',
      'idsIps.mock.ts',
      'types.ts',
      'ids-ips.css',
    ],
    status: 'partial',
    legacyScriptRanges: [
      {
        start: 'function rnd',
        end: '/* ─── Blocklists (real API)',
      },
    ],
  },
  {
    id: 'blocklists',
    directory: 'blocklists',
    component: 'BlocklistsView',
    nativeImport: '@/features/blocklists/BlocklistsView.vue',
    embedded: true,
    nativeSourceFiles: [
      'BlocklistsView.vue',
      'IpBlocklistsPanel.vue',
      'useBlocklists.ts',
      'blocklists.api.ts',
      'blocklists.utils.ts',
      'types.ts',
      'blocklists.css',
    ],
    legacyScriptRanges: [
      {
        start: '/* ─── Blocklists (real API)',
        end: '/* ─── Interfaces',
      },
    ],
    legacyScriptSnippets: [
      `// Fetch initial dashboard data (the cookie serves as authentication automatically)
API.get('/api/blocklists').then(r => {
  if (r.ok) loadBlocklists();
  else if (r.status !== 401) console.warn('blocklists fetch failed (daemon may be offline):', r.status);
}).catch(e => {
  console.warn('Dashboard data fetch failed:', e.message);
});
`,
      'let blocklistData = []; // populated from API\n',
    ],
  },
  {
    id: 'interfaces',
    directory: 'interfaces',
    component: 'InterfacesView',
    nativeImport: '@/features/interfaces/InterfacesView.vue',
    nativeSourceFiles: [
      'InterfacesView.vue',
      'useInterfaces.ts',
      'types.ts',
      'interfaces.css',
    ],
    status: 'partial',
    embedded: true,
    legacyCSSParity: false,
    legacyScriptRanges: [
      {
        start: '/* ─── Interfaces',
        end: '/* ─── DHCP leases',
      },
    ],
  },
  {
    id: 'routes',
    directory: 'routes',
    component: 'RoutesView',
    nativeImport: '@/features/routes/RoutesView.vue',
    nativeSourceFiles: [
      'RoutesView.vue',
      'routes.mock.ts',
      'types.ts',
      'routes.css',
    ],
    status: 'mockup',
    embedded: true,
  },
  {
    id: 'connections',
    directory: 'connections',
    component: 'ConnectionsView',
    nativeImport: '@/features/connections/ConnectionsView.vue',
    legacyScriptRanges: [
      {
        start: '/* ─── Connections (Live Traffic)',
        end: '/* ─── IDS/IPS',
      },
    ],
  },
  {
    id: 'dns',
    directory: 'dns',
    component: 'DnsView',
    nativeImport: '@/features/dns/DnsView.vue',
    legacyScriptRanges: [
      {
        start: '/* ─── DNS / Unbound',
        end: '/* ─── System',
      },
    ],
    legacyScriptSnippets: [
      'loadDNSOverrides();\n',
      "  if (page === 'dns')       loadDNSPage();\n",
      `  if (page !== 'dns' && dnsStatsTimer) {
    clearInterval(dnsStatsTimer);
    dnsStatsTimer = null;
  }
`,
    ],
  },
  {
    id: 'dhcp',
    directory: 'dhcp',
    component: 'DhcpView',
    nativeImport: '@/features/dhcp/DhcpView.vue',
    nativeSourceFiles: [
      'DhcpView.vue',
      'useDhcp.ts',
      'dhcp.mock.ts',
      'types.ts',
      'dhcp.css',
    ],
    status: 'mockup',
    embedded: true,
    legacyScriptRanges: [
      {
        start: '/* ─── DHCP leases',
        end: '/* ─── DNS / Unbound',
      },
    ],
  },
  {
    id: 'system',
    directory: 'settings',
    component: 'SettingsView',
    nativeImport: '@/features/settings/SettingsView.vue',
    nativeSourceFiles: [
      'SettingsView.vue',
      'useSettings.ts',
      'settings.api.ts',
      'types.ts',
      'settings.css',
    ],
    status: 'completed',
    legacyCSSParity: false,
    legacyScriptRanges: [
      {
        start: '/* ─── System',
        end: '/* ─── Logs',
      },
    ],
  },
  {
    id: 'logs',
    directory: 'logs',
    component: 'LogsView',
    nativeImport: '@/features/logs/LogsView.vue',
    nativeSourceFiles: [
      'LogsView.vue',
      'useLogs.ts',
      'logs.api.ts',
      'types.ts',
      'logs.css',
    ],
    status: 'completed',
    legacyCSSParity: false,
    legacyScriptRanges: [
      {
        start: '/* ─── Logs',
        end: 'lucide.createIcons();',
      },
    ],
    legacyScriptSnippets: [
      'let logPaused = false;\n',
      'let logLines  = [];\n',
    ],
  },
  {
    id: 'users',
    directory: 'settings',
    component: 'SettingsView',
    nativeImport: '@/features/settings/SettingsView.vue',
    embedded: true,
    legacyCSSParity: false,
  },
]

export const nativeOnlyPageDefinitions = [
  {
    id: 'tetragon',
    directory: 'tetragon',
    component: 'TetragonView',
    nativeImport: '@/features/tetragon/TetragonView.vue',
    nativeSourceFiles: [
      'TetragonView.vue',
      'TetragonNavItem.vue',
      'useTetragon.ts',
      'tetragon.api.ts',
      'tetragon.catalog.ts',
      'types.ts',
      'tetragon.css',
    ],
    navComponent: 'TetragonNavItem',
    navImport: '@/features/tetragon/TetragonNavItem.vue',
    insertAfter: 'idsips',
    navInsertBefore: 'system',
    status: 'completed',
    runtimeCompatibilitySnippets: [
      "pageTitles.tetragon = 'Tetragon — Runtime eBPF';",
    ],
  },
  {
    id: 'network',
    directory: 'network',
    component: 'NetworkView',
    nativeImport: '@/features/network/NetworkView.vue',
    nativeSourceFiles: [
      'NetworkView.vue',
      'NetworkNavItem.vue',
      'useNetwork.ts',
      'network.api.ts',
      'types.ts',
      'network.css',
    ],
    navComponent: 'NetworkNavItem',
    navImport: '@/features/network/NetworkNavItem.vue',
    insertAfter: 'connections',
    navInsertBefore: 'system',
    status: 'operational',
    runtimeCompatibilitySnippets: [
      "pageTitles.network = 'Rede — Interfaces, Rotas e DHCP';",
    ],
  },
]

export const composedPageDefinitions = pageDefinitions
  .filter((page) => !page.embedded)
  .flatMap((page) => [
    page,
    ...nativeOnlyPageDefinitions.filter(
      (nativePage) => nativePage.insertAfter === page.id,
    ),
  ])

export const generatedPageDefinitions = pageDefinitions.filter(
  (page) => !page.nativeImport,
)
export const promotedPageDefinitions = pageDefinitions.filter(
  (page) => page.nativeImport,
)

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function findElementStartById(source, tag, id) {
  const expression = new RegExp(
    `<${tag}\\b[^>]*\\bid=(?:"${escapeRegExp(id)}"|'${escapeRegExp(id)}')[^>]*>`,
    'i',
  )
  const match = expression.exec(source)
  if (!match) throw new Error(`Unable to find <${tag}> with id ${id}`)
  return match.index
}

function findElementStartByClass(source, tag, className) {
  const expression = new RegExp(
    `<${tag}\\b[^>]*\\bclass=(?:"[^"]*\\b${escapeRegExp(className)}\\b[^"]*"|'[^']*\\b${escapeRegExp(className)}\\b[^']*')[^>]*>`,
    'i',
  )
  const match = expression.exec(source)
  if (!match) throw new Error(`Unable to find <${tag}> with class ${className}`)
  return match.index
}

function findElementStartByAttribute(
  source,
  tag,
  attribute,
  value,
) {
  const expression = new RegExp(
    `<${tag}\\b[^>]*\\b${escapeRegExp(attribute)}=(?:"${escapeRegExp(value)}"|'${escapeRegExp(value)}')[^>]*>`,
    'i',
  )
  const match = expression.exec(source)
  if (!match) {
    throw new Error(
      `Unable to find <${tag}> with ${attribute}=${value}`,
    )
  }
  return match.index
}

export function extractBalancedElement(source, tag, start) {
  const tokenExpression = new RegExp(`<\\/?${tag}\\b[^>]*>`, 'gi')
  tokenExpression.lastIndex = start
  let depth = 0
  let firstToken = true

  for (let token = tokenExpression.exec(source); token; token = tokenExpression.exec(source)) {
    const closing = token[0].startsWith('</')
    const selfClosing = token[0].endsWith('/>')

    if (firstToken) {
      if (token.index !== start || closing) {
        throw new Error(`Invalid <${tag}> start at byte ${start}`)
      }
      firstToken = false
    }

    if (closing) depth--
    else if (!selfClosing) depth++

    if (depth === 0) {
      return source.slice(start, tokenExpression.lastIndex)
    }
  }

  throw new Error(`Unclosed <${tag}> starting at byte ${start}`)
}

export function extractElementById(source, tag, id) {
  return extractBalancedElement(source, tag, findElementStartById(source, tag, id))
}

export function extractElementByClass(source, tag, className) {
  return extractBalancedElement(source, tag, findElementStartByClass(source, tag, className))
}

export function extractElementByAttribute(
  source,
  tag,
  attribute,
  value,
) {
  return extractBalancedElement(
    source,
    tag,
    findElementStartByAttribute(source, tag, attribute, value),
  )
}

function extractInlineScript(source) {
  const expression = /<script([^>]*)>([\s\S]*?)<\/script>/gi
  const matches = [...source.matchAll(expression)].filter(
    (match) => !/\bsrc\s*=/.test(match[1]),
  )
  if (matches.length !== 1) {
    throw new Error(`Expected one inline dashboard script, found ${matches.length}`)
  }
  return {
    source: matches[0][2],
    start: matches[0].index,
    end: matches[0].index + matches[0][0].length,
  }
}

function sliceBetween(source, startMarker, endMarker, from = 0) {
  const start = source.indexOf(startMarker, from)
  if (start < 0) throw new Error(`Unable to find marker ${startMarker}`)
  const end = source.indexOf(endMarker, start + startMarker.length)
  if (end < 0) throw new Error(`Unable to find marker ${endMarker}`)
  return source.slice(start, end)
}

function removeBetween(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker)
  if (start < 0) throw new Error(`Unable to find marker ${startMarker}`)
  const end = source.indexOf(endMarker, start + startMarker.length)
  if (end < 0) throw new Error(`Unable to find marker ${endMarker}`)
  return source.slice(0, start) + source.slice(end)
}

function removeMarkedRanges(source, ranges) {
  const spans = ranges
    .map((range) => {
      const start = source.indexOf(range.start)
      if (start < 0) throw new Error(`Unable to find marker ${range.start}`)
      const end = source.indexOf(range.end, start + range.start.length)
      if (end < 0) throw new Error(`Unable to find marker ${range.end}`)
      return { start, end }
    })
    .sort((left, right) => left.start - right.start)

  const merged = []
  for (const span of spans) {
    const previous = merged.at(-1)
    if (previous && span.start <= previous.end) {
      previous.end = Math.max(previous.end, span.end)
    } else {
      merged.push({ ...span })
    }
  }

  let cursor = 0
  let result = ''
  for (const span of merged) {
    result += source.slice(cursor, span.start)
    cursor = span.end
  }
  return result + source.slice(cursor)
}

function cssRuleSpan(source, selector) {
  const start = source.indexOf(`${selector} {`)
  if (start < 0) throw new Error(`Unable to find CSS selector ${selector}`)
  const opening = source.indexOf('{', start)
  let depth = 0
  for (let index = opening; index < source.length; index++) {
    if (source[index] === '{') depth++
    if (source[index] === '}') depth--
    if (depth === 0) return { start, end: index + 1 }
  }
  throw new Error(`Unclosed CSS selector ${selector}`)
}

function extractCSSRule(source, selector) {
  const span = cssRuleSpan(source, selector)
  return source.slice(span.start, span.end)
}

function removeCSSRule(source, selector) {
  const span = cssRuleSpan(source, selector)
  return source.slice(0, span.start) + source.slice(span.end)
}

function legacyCSSForVueRuntime(styles) {
  let firstStyle = removeBetween(
    styles[0],
    '/* ── Blocked connection row',
    '/* ── Gauge bars (legacy)',
  )
  firstStyle = removeCSSRule(firstStyle, '.num-hero')
  firstStyle = removeBetween(
    firstStyle,
    '/* ── Metric cards',
    '/* ── Layout grids',
  )
  firstStyle = removeBetween(
    firstStyle,
    '/* ── Interfaces',
    '/* ── Tables',
  )
  const connectionsMarker =
    '/* ── Connections workspace ──────────────────────────────── */'
  const connectionsStart =
    firstStyle.indexOf(connectionsMarker)
  if (connectionsStart < 0) {
    throw new Error(`Unable to find marker ${connectionsMarker}`)
  }
  return firstStyle.slice(0, connectionsStart).trimEnd()
}

function promotedConnectionsCSS(styles) {
  const blockedStart = styles[0].indexOf('/* ── Blocked connection row')
  const blockedEnd = styles[0].indexOf('/* ── Gauge bars (legacy)')
  const workspaceStart = styles[0].indexOf(
    '/* ── Connections workspace ──────────────────────────────── */',
  )
  if (blockedStart < 0 || blockedEnd < 0 || workspaceStart < 0) {
    throw new Error('Unable to extract promoted Connections CSS')
  }
  return `${styles[0].slice(blockedStart, blockedEnd)}\n${styles[0].slice(workspaceStart)}`
}

function promotedFirewallCSS(styles) {
  return [
    sliceBetween(
      styles[0],
      '/* ── Action badges',
      '/* ── Toggle switch',
    ),
    sliceBetween(
      styles[0],
      '/* ── Toggle switch',
      '/* ── Buttons',
    ),
    sliceBetween(
      styles[0],
      '/* ── Modal ─',
      '/* ── Download progress',
    ),
  ].join('\n')
}

function promotedNatCSS(styles) {
  return [
    sliceBetween(
      styles[0],
      '/* ── Proto badge',
      '/* ── Toggle switch',
    ),
    sliceBetween(
      styles[0],
      '/* ── Toggle switch',
      '/* ── Buttons',
    ),
  ].join('\n')
}

function promotedDnsCSS(styles) {
  return sliceBetween(
    styles[0],
    '/* ── DNS blocklist',
    '/* ── Notification toast',
  )
}

function promotedIdsIpsCSS(styles) {
  return [
    sliceBetween(
      styles[0],
      '/* ── Action badges',
      '/* ── Proto badge',
    ),
    sliceBetween(
      styles[0],
      '/* ── Toggle switch',
      '/* ── Buttons',
    ),
    sliceBetween(
      styles[0],
      '/* ── Ruleset cards',
      '/* ── Conntrack table',
    ),
    sliceBetween(
      styles[0],
      '/* ── Download progress',
      '/* ── Drag handle',
    ),
  ].join('\n')
}

function promotedBlocklistsCSS(styles) {
  return [
    sliceBetween(
      styles[0],
      '/* ── Toggle switch',
      '/* ── Buttons',
    ),
    sliceBetween(
      styles[0],
      '/* ── DNS blocklist',
      '/* ── Notification toast',
    ),
  ].join('\n')
}

function promotedRoutesCSS(styles) {
  return sliceBetween(
    styles[0],
    '/* ── Proto badge',
    '/* ── Toggle switch',
  )
}

function promotedDhcpCSS(styles) {
  return sliceBetween(
    styles[0],
    '/* ── DHCP lease',
    '/* ── DNS blocklist',
  )
}

function promotedDashboardCSS(styles) {
  return [
    extractCSSRule(styles[0], '.num-hero'),
    sliceBetween(
      styles[0],
      '/* ── Metric cards',
      '/* ── Layout grids',
    ),
    sliceBetween(
      styles[0],
      '/* ── Interfaces',
      '/* ── Responsive',
    ),
    sliceBetween(
      styles[0],
      '/* ── Responsive',
      '/* ── Tables',
    ),
    styles[1],
  ].join('\n')
}

function legacyScriptWithoutPromotedPages(source) {
  const ranges = [
    {
      start: '/* ─── Nav',
      end: '/* ─── Toast',
    },
    ...promotedPageDefinitions.flatMap(
      (page) => page.legacyScriptRanges ?? [],
    ),
  ]
  let runtimeSource = removeMarkedRanges(source, ranges)
  for (const page of promotedPageDefinitions) {
    for (const snippet of page.legacyScriptSnippets ?? []) {
      if (!runtimeSource.includes(snippet)) {
        // The Vue-owned navigation range can remove page-specific lazy-load
        // hooks before this cleanup pass. Treat those as already removed, but
        // still fail when the snippet never existed in the legacy source.
        if (source.includes(snippet)) continue
        throw new Error(
          `Unable to find classic runtime snippet for ${page.id}`,
        )
      }
      runtimeSource = runtimeSource.replace(snippet, '')
    }
  }
  // Navigation and page titles are owned by the Vue application shell.
  // Runtime snippets that mutate the former pageTitles object are omitted.
  return runtimeSource
}

function removeElementById(source, tag, id) {
  const markup = extractElementById(source, tag, id)
  return source.replace(markup, '')
}

export function normalizeMarkup(source) {
  return source
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/>\s+</g, '><')
    .trim()
}

export function sha256(source) {
  return createHash('sha256').update(source).digest('hex')
}

export function viteIndex(head) {
  const runtimeHead = head
    .replace(
      /(<title>[\s\S]*?<\/title>)/i,
      '$1\n<meta name="color-scheme" content="dark light">\n<script src="/generated/theme-bootstrap.js"></script>',
    )
    .replace(
      '<link rel="stylesheet" href="/vendor/fonts.css">',
      '<link rel="stylesheet" href="/vendor/fonts.css">\n<link rel="stylesheet" href="/generated/notification-lifecycle.css">\n<link rel="stylesheet" href="/generated/security-onboarding.css">',
    )
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
${runtimeHead}
<meta name="secentral-native-first-login-gate" content="1">
<meta name="secentral-native-network-provisioning" content="1">
<meta name="secentral-native-firewall-commit-confirm" content="1">
<meta name="secentral-native-transient-notices" content="1">
<link rel="icon" href="/favicon.ico" type="image/x-icon">
<script src="/generated/notification-lifecycle.js"></script>
</head>
<body>
<div id="app"></div>
<script src="/generated/security-onboarding.js" defer></script>
<script src="/generated/network-provisioning.js"></script>
<script src="/generated/firewall-commit-confirm.js"></script>
<script type="module" src="/src/main.ts"></script>
</body>
</html>
`
}

export async function readLegacySources() {
  const [source, loginSource] = await Promise.all([
    readFile(dashboardPath, 'utf8'),
    readFile(loginPath, 'utf8'),
  ])
  const styles = [...source.matchAll(/<style(?:\s[^>]*)?>([\s\S]*?)<\/style>/gi)].map(
    (match) => match[1],
  )
  if (styles.length !== 2) {
    throw new Error(`Expected two dashboard style blocks, found ${styles.length}`)
  }

  const headMatch = /<head>([\s\S]*?)<\/head>/i.exec(source)
  if (!headMatch) throw new Error('Unable to locate dashboard head')
  const head = headMatch[1]
    .replace(/<style(?:\s[^>]*)?>[\s\S]*?<\/style>/gi, '')
    .trim()

  const inlineScript = extractInlineScript(source)
  const sidebar = extractElementByClass(source, 'aside', 'sidebar')
  const topbar = extractElementByClass(source, 'div', 'topbar')
  const pages = Object.fromEntries(
    pageDefinitions.map((page) => [
      page.id,
      extractElementById(source, 'div', `page-${page.id}`),
    ]),
  )

  const preScriptOverlays = sliceBetween(
    source,
    '<!-- Rule modal -->',
    '<!-- ═══════════════════════════════════════════════════ SCRIPTS -->',
  ).trim()
  const postScriptOverlays = sliceBetween(
    source,
    '<!-- Updates Modal -->',
    '</body>',
    inlineScript.end,
  ).trim()
  const fullOverlays = `${preScriptOverlays}\n\n${postScriptOverlays}`
  let overlays = fullOverlays
  const promotedOverlayMarkup = {}
  for (const page of promotedPageDefinitions) {
    const ownedMarkup = []
    for (const overlay of page.ownedOverlayIDs ?? []) {
      ownedMarkup.push(
        extractElementById(fullOverlays, overlay.tag, overlay.id),
      )
      overlays = removeElementById(overlays, overlay.tag, overlay.id)
    }
    promotedOverlayMarkup[page.id] = ownedMarkup.join('\n')
  }
  overlays = overlays.trim()

  const bodyStart = source.indexOf('<body>')
  const bodyEnd = source.indexOf('</body>', inlineScript.end)
  if (bodyStart < 0 || bodyEnd < 0) throw new Error('Unable to locate dashboard body')
  const originalBodyWithoutScript =
    source.slice(bodyStart + '<body>'.length, inlineScript.start) +
    source.slice(inlineScript.end, bodyEnd)

  const assembledBody = [
    '<div class="app">',
    sidebar,
    '<div class="main">',
    topbar,
    ...pageDefinitions.map((page) => pages[page.id]),
    '</div>',
    '</div>',
    fullOverlays,
  ].join('\n')

  if (normalizeMarkup(originalBodyWithoutScript) !== normalizeMarkup(assembledBody)) {
    const normOrig = normalizeMarkup(originalBodyWithoutScript)
    const normAsm = normalizeMarkup(assembledBody)
    console.error('DEBUG: normOrig length:', normOrig.length, 'normAsm length:', normAsm.length)
    for (let i = 0; i < Math.max(normOrig.length, normAsm.length); i++) {
      if (normOrig[i] !== normAsm[i]) {
        console.error('DEBUG diff index:', i)
        console.error('Orig:', normOrig.slice(Math.max(0, i - 40), i + 40))
        console.error('Asm :', normAsm.slice(Math.max(0, i - 40), i + 40))
        break
      }
    }
    throw new Error('Extracted Vue sections do not reproduce the original dashboard body')
  }

  return {
    source,
    sourceHash: sha256(source),
    loginSource,
    loginHash: sha256(loginSource),
    head,
    css: legacyCSSForVueRuntime(styles),
    promotedCSS: {
      dashboard: promotedDashboardCSS(styles),
      firewall: promotedFirewallCSS(styles),
      nat: promotedNatCSS(styles),
      idsips: promotedIdsIpsCSS(styles),
      blocklists: promotedBlocklistsCSS(styles),
      routes: promotedRoutesCSS(styles),
      connections: promotedConnectionsCSS(styles),
      dns: promotedDnsCSS(styles),
      dhcp: promotedDhcpCSS(styles),
    },
    promotedMarkup: Object.fromEntries(
      promotedPageDefinitions.map((page) => [
        page.id,
        [pages[page.id], promotedOverlayMarkup[page.id]]
          .filter(Boolean)
          .join('\n'),
      ]),
    ),
    script: legacyScriptWithoutPromotedPages(inlineScript.source),
    sidebar,
    topbar,
    pages,
    overlays,
    normalizedBodyHash: sha256(normalizeMarkup(originalBodyWithoutScript)),
  }
}

export function vueTemplate(markup) {
  return `<template>\n${markup}\n</template>\n`
}

export function extractVueTemplate(source) {
  const match = /^<template>\n([\s\S]*)\n<\/template>\n$/.exec(source)
  if (!match) throw new Error('Generated component is not a markup-only Vue template')
  return match[1]
}

export function appSidebarSource(sidebar) {
  let markup = sidebar
  for (const page of pageDefinitions.filter((item) => item.embedded)) {
    const navItem = extractElementByAttribute(
      markup,
      'div',
      'data-page',
      page.id,
    )
    markup = markup.replace(navItem, '')
  }
  const navPages = nativeOnlyPageDefinitions.filter(
    (page) => page.navComponent && page.navImport,
  )

  for (const page of navPages) {
    const nextItem = extractElementByAttribute(
      markup,
      'div',
      'data-page',
      page.navInsertBefore,
    )
    markup = markup.replace(
      nextItem,
      `<${page.navComponent} />\n    ${nextItem}`,
    )
  }

  const imports = navPages
    .map(
      (page) =>
        `import ${page.navComponent} from '${page.navImport}'`,
    )
    .join('\n')

  return `<script setup lang="ts">
${imports}
</script>

<template>
${markup}
</template>
`
}

export function dashboardAppSource() {
  const imports = [
    "import LegacyOverlays from '@/generated/layout/LegacyOverlays.vue'",
    "import AppSidebar from '@/generated/layout/AppSidebar.vue'",
    "import LegacyTopbar from '@/generated/layout/LegacyTopbar.vue'",
    '',
    ...composedPageDefinitions.map((page) => {
      const componentPath =
        page.nativeImport ??
        `@/generated/pages/${page.directory}/${page.component}.vue`
      return `import ${page.component} from '${componentPath}'`
    }),
  ].join('\n')

  const pageComponents = composedPageDefinitions
    .map((page) => `      <${page.component} />`)
    .join('\n')
  return `<script setup lang="ts">
${imports}
</script>

<template>
  <div class="app">
    <AppSidebar />
    <div class="main">
      <LegacyTopbar />
${pageComponents}
    </div>
  </div>
  <LegacyOverlays />
</template>
`
}
