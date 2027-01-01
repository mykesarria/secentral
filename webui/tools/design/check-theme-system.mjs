import fs from 'node:fs'
import path from 'node:path'

const root = process.cwd()
const read = rel => fs.readFileSync(path.join(root, rel), 'utf8')
const exists = rel => fs.existsSync(path.join(root, rel))

const contract = read('src/app/theme-contract.css')
const components = read('src/app/design-system.css')
const modernDark = read('src/app/themes/modern-dark.css')
const modernLight = read('src/app/themes/modern-light.css')
const classicDark = read('src/app/themes/classic-dark.css')
const main = read('src/main.ts')
const appShell = read('src/app/AppShell.vue')
const settings = read('src/features/settings/SettingsView.vue')
const themeRuntime = read('src/app/theme.ts')
const indexGenerator = read('tools/legacy/source.mjs')
const themeBootstrap = read('public/generated/theme-bootstrap.js')
const dashboardCharts = read('src/features/dashboard/useDashboardCharts.ts')
const connectionCharts = read('src/features/connections/useConnectionChart.ts')

const failures = []
const requireText = (value, text, label) => {
  if (!value.includes(text)) failures.push(`${label}: missing ${JSON.stringify(text)}`)
}
const rejectText = (value, text, label) => {
  if (value.includes(text)) failures.push(`${label}: must not contain ${JSON.stringify(text)}`)
}

// Base bundle: shared structure only. Theme assets are resolved lazily by theme.ts.
requireText(main, "import './app/theme-contract.css'", 'main imports shared theme contract')
requireText(main, "import './app/design-system.css'", 'main imports shared component language')
requireText(main, 'await applyInitialTheme()', 'initial theme stylesheet loads before Vue mount')
for (const obsolete of [
  "import './app/theme-tokens.css'",
  "import './app/classic-theme.css'",
  'visual-refinement.css',
  'visual-hierarchy.css',
]) rejectText(main, obsolete, 'base bundle theme isolation')

for (const file of [
  'src/app/themes/modern-dark.css',
  'src/app/themes/modern-light.css',
  'src/app/themes/classic-dark.css',
]) {
  if (!exists(file)) failures.push(`missing theme asset ${file}`)
}

for (const token of [
  '--surface-page', '--surface-shell', '--surface-card', '--surface-control',
  '--line-subtle', '--line-default', '--line-strong', '--shadow-surface',
  '--glow-blue', '--glow-cyan', '--glow-green', '--glow-amber', '--glow-red',
]) requireText(contract, token, 'shared semantic theme contract')
requireText(contract, ':root[data-effects="reduced"]', 'explicit reduced-effects contract')
requireText(contract, '@media (prefers-reduced-motion: reduce)', 'system reduced-effects preference')

for (const [name, source] of [
  ['shared theme contract', contract],
  ['shared component language', components],
  ['modern dark theme', modernDark],
  ['modern light theme', modernLight],
  ['classic dark theme', classicDark],
  ['theme runtime', themeRuntime],
]) rejectText(source, 'prefers-reduced-transparency', `${name} browser compatibility`)

const themeFiles = {
  'modern-dark': modernDark,
  'modern-light': modernLight,
  'classic-dark': classicDark,
}
for (const [theme, css] of Object.entries(themeFiles)) {
  requireText(css, `data-theme='${theme}'`, `${theme} isolated asset`)
  for (const token of [
    '--theme-page', '--theme-shell', '--theme-topbar', '--theme-surface-1',
    '--theme-text-strong', '--theme-text', '--theme-text-muted',
    '--theme-line', '--theme-line-focus', '--theme-accent',
    '--state-success', '--state-warning', '--state-danger', '--state-info',
    '--chart-primary', '--chart-secondary', '--chart-tertiary', '--chart-grid',
    '--chart-tick', '--theme-acrylic', '--theme-panel-aurora', '--theme-button-aurora',
  ]) requireText(css, token, `${theme} self-contained theme contract`)
}

// Canonical SECENTRAL v0.4 values copied from secentral-identidade-visual-fluent-design.html.
for (const marker of [
  '--theme-page: #040609',
  '--theme-shell: #06090e',
  '--theme-topbar: #070b11',
  '--theme-surface-1: #0a0e14',
  '--theme-text-strong: #f5f8fc',
  '--theme-text: #d5deea',
  '--theme-text-muted: #8f9daf',
  '--theme-line: rgba(147, 166, 190, 0.16)',
  '--theme-accent: #4f7fff',
  '--chart-primary: #5f8fff',
  '--chart-secondary: #37c1c5',
  '--chart-tertiary: #9b85f5',
  '--chart-success: #41c68b',
  '--chart-warning: #e1aa47',
  '--chart-danger: #ed6579',
  '--chart-grid: rgba(174, 193, 217, 0.07)',
  '--chart-tick: #77869a',
]) requireText(modernDark, marker, 'modern-dark canonical identity value')

for (const marker of [
  '--theme-page: #edf3fb',
  '--theme-shell: #ffffff',
  '--theme-topbar: #f7faff',
  '--theme-surface-1: #ffffff',
  '--theme-surface-2: #f7faff',
  '--theme-surface-3: #eef3fb',
  '--theme-surface-4: #dbe7f6',
  '--theme-surface-hover: #e8f0fb',
  '--theme-surface-active: #dfeafa',
  '--theme-text-strong: #10243e',
  '--theme-text: #274160',
  '--theme-text-muted: #55708f',
  '--theme-text-faint: #526d8a',
  '--theme-text-disabled: #66778c',
  '--action-text: #1f5fc5',
  '--state-normal-text: var(--state-success-strong)',
  '--state-warning-text: var(--state-warning-strong)',
  '--state-critical-text: var(--state-danger-strong)',
  '--state-unavailable-text: #526d8a',
  '--theme-line: rgba(44, 95, 170, 0.13)',
  '--theme-line-focus: rgba(37, 99, 235, 0.70)',
  '--theme-line-functional: #6f86a3',
  '--chart-primary: #2563eb',
  '--chart-secondary: #0891b2',
  '--chart-tertiary: #7c3aed',
  '--chart-success: #168044',
  '--chart-warning: #a45a08',
  '--chart-danger: #b4232b',
  '--chart-grid: rgba(44, 95, 170, 0.10)',
  '--chart-tick: #526d8a',
]) requireText(modernLight, marker, 'modern-light canonical identity value')

// Modern Light must carry the reference material language, not just invert colors.
for (const marker of [
  'Modern Light application mapping',
  ":root[data-theme='modern-light'] body",
  'Acrylic is reserved for transient surfaces exactly as in the reference.',
  'backdrop-filter: blur(22px) saturate(125%)',
  '.ui-select-menu',
  '.ui-datetime-panel',
  '.ui-confirm',
  '.first-login-modal',
  '.fw-table',
  '--chart-tooltip:',
  ':focus-visible',
  '--ui-radius-button: 7px',
  'linear-gradient(100deg, #2093de 0%, #23a3e7 48%, #29acec 76%, #34b3ee 100%)',
  'Modern Light screenshot-led dark-leak containment',
  "#page-dashboard .dashboard-chart-controls",
  "#page-firewall .fw-toolbar",
  "#page-connections .conn-context-card",
  ".dns-list-toolbar, .dns-override-toolbar, .dns-event-toolbar",
  ".network-filter-toolbar, .network-pagination, .network-toolbar",
  "#page-idsips :where(.ids-actionbar, .ids-periodbar)",
  "#page-tetragon .tetragon-hero",
  "#page-system .cfg-diag-output",
  'MODERN LIGHT R5 COMPONENT CLOSURE',
  'MODERN LIGHT R6 DASHBOARD AND SWITCH POLISH',
  '#page-dashboard .mcard .num-hero',
  '.sys-stat-bar-bg',
  '.dashboard-service-bar',
  '#page-connections :where(.conn-capture-panel, .conn-capture-signal)',
]) requireText(modernLight, marker, 'modern-light global material coverage')

for (const marker of [
  'MODERN DARK R6 QUIET CONTROL POLISH',
  '.ui-select-trigger',
  '[aria-haspopup="listbox"]',
  '#page-connections :where(.conn-capture-panel, .conn-capture-signal)',
]) requireText(modernDark, marker, 'modern-dark quiet control coverage')

// Theme-specific presentation must not leak into feature styles.
function walkCss(dir) {
  const out = []
  for (const entry of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
    const rel = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkCss(rel))
    else if (entry.isFile() && entry.name.endsWith('.css')) out.push(rel)
  }
  return out
}
for (const file of walkCss('src/features')) {
  const css = read(file)
  if (css.includes('data-theme')) failures.push(`${file}: feature CSS must be theme-neutral (found data-theme selector)`)
}

for (const marker of [
  '.btn-primary', '.btn-success', '.btn-warning', '.btn-danger',
  '.pill-ok', '.pill-warn', '.pill-err', '.badge-fwd',
  '.theme-preview', '.ui-switch.is-checked',
]) requireText(components, marker, 'shared component language')
requireText(components, ':root:not([data-theme="classic-dark"])', 'modern component language remains scoped away from classic where required')
if (/\.nav-dot\s*\{[^}]*background:[^}]*!important/s.test(components)) {
  failures.push('generic nav-dot color must not override chart or service indicator colors')
}

// Runtime: local persistence, OS detection only without preference, lazy atomic load, safe fallback.
requireText(themeRuntime, "'modern-dark' | 'modern-light' | 'classic-dark'", 'typed theme choices')
requireText(themeRuntime, "'auto' | 'reduced'", 'typed effect choices')
requireText(themeRuntime, 'secentral.theme', 'local theme persistence')
requireText(themeRuntime, 'secentral.effects', 'local effects persistence')
for (const [theme, importName] of [
  ['modern-dark', 'modernDarkThemeUrl'],
  ['modern-light', 'modernLightThemeUrl'],
  ['classic-dark', 'classicDarkThemeUrl'],
]) {
  requireText(themeRuntime, `import ${importName} from './themes/${theme}.css?url&no-inline'`, `${theme} non-inlined asset URL`)
  requireText(themeRuntime, `'${theme}': ${importName}`, `${theme} lazy asset mapping`)
}
requireText(themeRuntime, "matchMedia('(prefers-color-scheme: light)')", 'initial OS/browser color preference')
requireText(themeRuntime, "link.rel = 'stylesheet'", 'lazy stylesheet loader')
requireText(themeRuntime, 'await loadThemeStylesheet(safeTheme)', 'atomic switch waits for CSS load')
requireText(themeRuntime, 'const previousLink = activeThemeLink', 'atomic switch preserves current theme until ready')
requireText(themeRuntime, 'removeThemeLink(previousLink)', 'inactive theme stylesheet is removed')
requireText(themeRuntime, 'requestedTheme !== DEFAULT_THEME', 'modern-dark initial technical fallback')
requireText(themeRuntime, 'secentral:theme-change', 'dynamic theme-change event')
requireText(themeRuntime, 'POINTER_SURFACE_SELECTOR', 'pointer-responsive lighting runtime')
requireText(themeRuntime, 'MutationObserver', 'lazy route CSS ordering guard')
requireText(themeRuntime, 'ensureThemeStylesheetLast', 'active theme remains last in stylesheet cascade')
requireText(themeRuntime, 'queueThemeStylesheetOrder()', 'theme activation reasserts cascade order')
for (const forbidden of ['prefetch', 'preload']) {
  if (new RegExp(`rel\\s*=\\s*['\"]${forbidden}['\"]`, 'i').test(themeRuntime)) {
    failures.push(`theme runtime must not ${forbidden} inactive themes`)
  }
}

requireText(indexGenerator, '<meta name=\"color-scheme\" content=\"dark light\">', 'generated index declares both color schemes')
requireText(indexGenerator, '/generated/theme-bootstrap.js', 'pre-paint bootstrap is loaded as an external script')
requireText(themeBootstrap, "root.dataset.theme = theme", 'pre-paint theme bootstrap')
requireText(themeBootstrap, "root.dataset.effects = effects", 'pre-paint effects bootstrap')
requireText(themeBootstrap, "matchMedia('(prefers-color-scheme: light)')", 'pre-paint OS/browser theme detection')

// Theme changes must not remount the current Vue page and lose local state.
rejectText(appShell, '${activePage}:${theme.currentTheme.value}', 'page component key must not depend on theme')
requireText(appShell, ':key="activePage"', 'page component identity is stable across theme changes')
requireText(appShell, 'flushPendingThemeNotice()', 'initial fallback notice is flushed after notice center mounts')

// Canvas charts read theme CSS and refresh on dynamic theme changes instead of relying on page remounts.
for (const [source, label] of [
  [dashboardCharts, 'dashboard charts'],
  [connectionCharts, 'connection charts'],
]) {
  requireText(source, 'getChartTheme', `${label} uses CSS chart contract`)
  requireText(source, 'watch(appTheme.currentTheme', `${label} refreshes after dynamic theme switch`)
  rejectText(source, "backgroundColor: 'rgba(10,15,26,.96)'", `${label} must not pin dark tooltip background`)
}

requireText(settings, 'Tema da interface', 'settings appearance control')
requireText(settings, 'Moderno escuro — padrão', 'modern-dark option')
requireText(settings, 'Moderno claro — Fluent', 'modern-light option')
requireText(settings, 'Clássico SECENTRAL — tema original', 'classic option')
requireText(settings, ':disabled="appTheme.themeLoading.value"', 'theme control locks during atomic first-load switch')
requireText(settings, 'Reduzidos — sem transparência ou movimento', 'reduced-effects option')

const expected = [
  ['src/features/dashboard/components/DashboardUpdatesCard.vue', 'dashboard-update-button-primary'],
  ['src/features/firewall/FirewallView.vue', 'btn btn-primary'],
  ['src/features/nat/NatView.vue', 'btn btn-primary'],
  ['src/features/connections/ConnectionsView.vue', '<button type="button" class="btn btn-primary" @click="applyFilters">'],
  ['src/features/settings/SettingsView.vue', 'btn btn-primary'],
  ['src/features/network/NetworkView.vue', 'btn btn-primary'],
  ['src/features/ids-ips/IdsIpsView.vue', 'btn btn-primary'],
  ['src/features/dns/DnsView.vue', 'btn btn-success'],
]
for (const [file, marker] of expected) requireText(read(file), marker, file)

function rgb(hex) {
  const n = Number.parseInt(hex.slice(1), 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255].map(v => v / 255)
}
function luminance(hex) {
  return rgb(hex).map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
    .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0)
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}
const pairs = {
  modernBody: ['#040609', '#d5deea'],
  modernMuted: ['#040609', '#8f9daf'],
  modernStrong: ['#0a0e14', '#f5f8fc'],
  lightBody: ['#edf3fb', '#274160'],
  lightMuted: ['#edf3fb', '#55708f'],
  lightStrong: ['#ffffff', '#10243e'],
  lightFaint: ['#ffffff', '#526d8a'],
}
for (const [name, [background, foreground]] of Object.entries(pairs)) {
  const ratio = contrast(background, foreground)
  if (ratio < 4.5) failures.push(`${name} text contrast ${ratio.toFixed(2)}:1 is below 4.5:1`)
}

if (failures.length) {
  console.error('Theme system verification failed:')
  failures.forEach(item => console.error(`- ${item}`))
  process.exit(1)
}
console.log(`Theme system verified: 3 lazy themes, ${Object.keys(pairs).length} contrast pairs, theme-neutral feature CSS and dynamic canvas refresh`)
