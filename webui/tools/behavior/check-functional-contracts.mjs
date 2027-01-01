#!/usr/bin/env node

import assert from 'node:assert/strict'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..')
const read = async (relative) => await readFile(path.join(root, relative), 'utf8')
const results = []

async function check(name, fn) {
  try {
    await fn()
    results.push({ name, ok: true })
    console.log(`[PASS] ${name}`)
  } catch (error) {
    results.push({ name, ok: false, error })
    console.error(`[FAIL] ${name}: ${error.message || String(error)}`)
  }
}

function includesAll(source, values, context) {
  for (const value of values) assert.ok(source.includes(value), `${context}: ausente ${JSON.stringify(value)}`)
}

async function builtAsset(prefix) {
  const assetDir = path.join(root, 'cmd/manager/web/app/assets')
  const matches = (await readdir(assetDir)).filter((name) => name.startsWith(`${prefix}-`) && name.endsWith('.js'))
  assert.equal(matches.length, 1, `esperado um chunk ${prefix}-*.js; encontrados ${matches.length}`)
  return { name: matches[0], source: await readFile(path.join(assetDir, matches[0]), 'utf8') }
}

// The root tsconfig only holds references, so a bare `vue-tsc --noEmit` checks
// no file at all and always passes.
await check('Verificação de tipos cobre o código da aplicação', async () => {
  const { scripts } = JSON.parse(await read('webui/package.json'))
  const project = JSON.parse(await read('webui/tsconfig.app.json'))
  assert.match(scripts['check:types'] || '', /vue-tsc --noEmit -p tsconfig\.app\.json/, 'check:types deve apontar para tsconfig.app.json')
  for (const name of ['build', 'typecheck']) includesAll(scripts[name], ['npm run check:types'], `script ${name}`)
  includesAll(project.include.join(' '), ['src/**/*.ts', 'src/**/*.vue'], 'tsconfig.app.json')
})

await check('Registro assíncrono das onze telas com loading, erro e retry', async () => {
  const source = await read('webui/src/app/pageRegistry.ts')
  const pages = ['dashboard', 'firewall', 'nat', 'connections', 'dns', 'idsips', 'tetragon', 'vpn', 'network', 'system', 'logs']
  for (const page of pages) assert.ok(source.includes(`'${page}'`), `página ausente: ${page}`)
  const views = ['dashboard/DashboardView.vue', 'firewall/FirewallView.vue', 'nat/NatView.vue', 'connections/ConnectionsView.vue', 'dns/DnsView.vue', 'ids-ips/IdsIpsView.vue', 'security/SecurityView.vue', 'vpn/VPNView.vue', 'network/NetworkView.vue', 'settings/SettingsView.vue', 'logs/LogsView.vue']
  for (const view of views) assert.ok(source.includes(`import('@/features/${view}')`), `import assíncrono ausente: ${view}`)
  assert.equal((source.match(/component:\s*lazyPage\(/g) || []).length, 11, 'quantidade de páginas lazy mudou')
  includesAll(source, ['defineAsyncComponent', 'loadingComponent: AppPageLoading', 'errorComponent: AppPageError', 'attempts <= 2', 'timeout: 30_000'], 'lazy page')
})

await check('VPN WireGuard usa estado real, firewall roteado e provisionamento privado de uso único', async () => {
  const registry = await read('webui/src/app/pageRegistry.ts')
  const sidebar = await read('webui/src/app/AppSidebar.vue')
  const view = await read('webui/src/features/vpn/VPNView.vue')
  const hook = await read('webui/src/features/vpn/useVPN.ts')
  const api = await read('webui/src/features/vpn/vpn.api.ts')
  const types = await read('webui/src/features/vpn/types.ts')
  includesAll(registry, ["id: 'vpn'", "label: 'VPN'", "import('@/features/vpn/VPNView.vue')"], 'registro VPN')
  assert.ok(sidebar.includes("pages: ['dns', 'idsips', 'vpn']"), 'VPN deve permanecer após IDS/IPS na seção de proteção')
  includesAll(view, ['id="page-vpn"', 'data-feature-status="wireguard-complete"', 'Pares e handshakes', 'Rotas separadas por cliente', 'Firewall integrado', 'Teste simples em três passos', 'UiConfirmDialog'], 'tela VPN')
  includesAll(hook, ['fetchVPNOverview', 'saveVPNConfig', 'controlVPN', 'provisionVPNPeer', 'fetchCurrentSession', "session.role === 'admin'", 'setInterval', 'Number.isInteger(bits)', 'profile?.ipv4 || []', 'normalizeAccessNetworkList'], 'controle VPN')
  includesAll(api, ['/api/vpn/overview', '/api/vpn/config', '/api/vpn/peers/provision', '/api/vpn/control/', 'normalizeVPNOverview', 'addresses: stringList(overview.addresses)', 'peers: Array.isArray(overview.peers)', 'routes: stringList(overview.routes)'], 'API VPN')
  assert.ok(!types.includes('private_key') && !types.includes('preshared_key'), 'segredos não podem existir no contrato do navegador')
})

await check('Segurança preserva S1-S6 e conclui Correlações/controles reais na S7', async () => {
  const registry = await read('webui/src/app/pageRegistry.ts')
  const sidebar = await read('webui/src/app/AppSidebar.vue')
  const security = await read('webui/src/features/security/SecurityView.vue')
  const navigation = await read('webui/src/features/security/useSecurityNavigation.ts')
  const lynis = await read('webui/src/features/security/LynisView.vue')
  const lynisAPI = await read('webui/src/features/security/lynis.api.ts')
  const chkrootkit = await read('webui/src/features/security/ChkrootkitView.vue')
  const chkrootkitAPI = await read('webui/src/features/security/chkrootkit.api.ts')
  const findings = await read('webui/src/features/security/SecurityFindingsView.vue')
  const findingsAPI = await read('webui/src/features/security/security-findings.api.ts')
  const correlations = await read('webui/src/features/security/SecurityCorrelationsView.vue')
  const correlationsAPI = await read('webui/src/features/security/security-correlations.api.ts')
  const session = await read('webui/src/features/security/useSecuritySession.ts')
  includesAll(registry, [
    "id: 'tetragon'", "title: 'Segurança — Central de Segurança'", "label: 'Segurança'",
    "icon: 'shield-check'", "import('@/features/security/SecurityView.vue')",
  ], 'registro Segurança')
  includesAll(security, [
    "import SecurityOverview from './SecurityOverview.vue'", "import SecurityFindingsView from './SecurityFindingsView.vue'",
    "import SecurityCorrelationsView from './SecurityCorrelationsView.vue'", "import LynisView from './LynisView.vue'",
    "import ChkrootkitView from './ChkrootkitView.vue'", "import TetragonView from '@/features/tetragon/TetragonView.vue'",
    'id="page-security"', 'data-feature-status="s7-correlations"', "['overview', 'Visão geral']",
    "['findings', 'Achados']", "['correlations', 'Correlações']", "['tetragon', 'Tetragon']",
    "['lynis', 'Lynis']", "['chkrootkit', 'chkrootkit']", 'class="tabs security-primary-tabs"',
    '<SecurityOverview', '<SecurityFindingsView', '<SecurityCorrelationsView', '<TetragonView', '<LynisView', '<ChkrootkitView',
  ], 'Central de Segurança S7')
  includesAll(navigation, ['activeSection.value = section', 'SECURITY_SECTION_EVENT', "window.history.replaceState(null, '', '#/security')"], 'navegação interna local S7')
  assert.ok(!navigation.includes('window.history.pushState'), 'subguias Segurança não devem alterar a URL')
  assert.ok(!navigation.includes('/security?section='), 'subguias Segurança não devem usar query no hash')
  includesAll(lynis, ['data-security-module="lynis"', 'Executar auditoria', 'Achados da auditoria selecionada', 'Relatório técnico normalizado', 'lynis-report-table', 'lynis.timer', 'HOST LOCAL', 'session.canScan'], 'tela Lynis S4 preservada')
  includesAll(lynisAPI, ['/api/security/lynis/overview', '/api/security/lynis/history', '/api/security/lynis/runs/', '/api/security/lynis/audit', 'data.report', 'reportEntry'], 'API Lynis S4 preservada')
  includesAll(chkrootkit, ['data-security-module="chkrootkit"', 'data-feature-status="chkrootkit-complete"', 'Executar varredura', 'Detecções normalizadas', 'Verificações incompletas', 'RUN_DAILY', 'HOST LOCAL', 'não confirmam comprometimento', 'session.canScan', 'const signals = computed(() => chkrootkit.signals.value)', 'const incomplete = computed(() => chkrootkit.incomplete.value)'], 'tela chkrootkit S5')
  includesAll(chkrootkitAPI, ['/api/security/chkrootkit/overview', '/api/security/chkrootkit/history', '/api/security/chkrootkit/runs/', '/api/security/chkrootkit/scan', 'startChkrootkitScan'], 'API chkrootkit S5')
  includesAll(findings, ['data-security-module="findings"', 'data-feature-status="s6-normalized-findings"', 'Observações normalizadas', 'Proveniência', 'Correlações'], 'tela Achados S6 preservada')
  includesAll(findingsAPI, ['/api/security/findings', 'source', 'class', 'severity', 'status', 'source_errors'], 'API Achados S6')
  includesAll(correlations, ['data-security-module="correlations"', 'data-feature-status="s7-correlations"', 'não prova causalidade', 'security-evidence-list', 'Somente leitura'], 'tela Correlações S7')
  includesAll(correlationsAPI, ['/api/security/correlations', 'confidence', 'source_errors'], 'API Correlações S7')
  includesAll(session, ['canScan', 'canAdmin', 'Somente leitura'], 'RBAC da Central')
  assert.ok(!sidebar.includes("page === 'tetragon' ? 'tetragon-nav-item'"), 'Segurança não deve herdar identidade visual de item Tetragon')
  assert.ok(!sidebar.includes("if (page === 'tetragon') return 'Módulo não instalado'"), 'a Central de Segurança não é um serviço instalável')
})

await check('Visão geral de Segurança agrega seis fontes reais sem score global', async () => {
  const overview = await read('webui/src/features/security/SecurityOverview.vue')
  const behavior = await read('webui/src/features/security/useSecurityOverview.ts')
  const catalog = await read('webui/src/features/security/security.catalog.ts')
  includesAll(overview, ['data-security-overview="live"', 'Fontes consultadas', 'security.sources.value.length', 'Com atenção', 'Limite de responsabilidade', 'securitySourceActionLabel'], 'overview Segurança S7')
  includesAll(behavior, ['fetchTetragonOverview', 'fetchLynisOverview', 'fetchChkrootkitOverview', 'fetchIdsOverview', 'fetchFirewallStatus', 'fetchDnsStatus', 'fetchDnsStats', 'Promise.allSettled', 'useShellRuntimeState', "id: 'lynis'", "id: 'chkrootkit'", 'hardening_index', 'signal_count', 'schedule_safe'], 'agregação real S5')
  assert.ok(!catalog.includes("id: 'lynis'"), 'Lynis não deve voltar ao catálogo de módulos futuros')
  assert.ok(!catalog.includes("id: 'chkrootkit'"), 'chkrootkit não deve continuar no catálogo de módulos futuros após a S5')
  assert.ok(!/Math\.random|risk_score|security_score|mock|demo/i.test(behavior), 'S5 não deve inventar postura ou telemetria')
})

await check('Shell monta somente a tela ativa, desmonta na navegação e preserva estado na troca de tema', async () => {
  const source = await read('webui/src/app/AppShell.vue')
  includesAll(source, ['<Transition name="app-page" mode="out-in"', ':is="pageComponent"', ':key="activePage"'], 'AppShell')
  assert.ok(!source.includes(':key="`${activePage}:${theme.currentTheme.value}`"'), 'troca de tema não deve remontar a página ativa')
  assert.ok(!source.includes('v-show='), 'AppShell não deve manter páginas inativas montadas com v-show')
})

await check('Sidebar e Topbar implementam navegação adaptável, contexto e controles operacionais', async () => {
  const shell = await read('webui/src/app/AppShell.vue')
  const sidebar = await read('webui/src/app/AppSidebar.vue')
  const topbar = await read('webui/src/app/AppTopbar.vue')
  const registry = await read('webui/src/app/pageRegistry.ts')

  includesAll(shell, [
    "const SIDEBAR_STORAGE_KEY = 'secentral.sidebar.collapsed'",
    "const MOBILE_NAVIGATION_QUERY = '(max-width: 900px)'",
    "event.key.toLowerCase() !== 'b'",
    'target.isContentEditable',
    '@toggle-navigation="toggleNavigation"',
    '@navigate-settings="navigateSettings"',
    '@logout="leaveSession"',
  ], 'orquestração adaptável do shell')
  includesAll(sidebar, [
    "label: 'Operação'",
    "label: 'Proteção'",
    "label: 'Administração'",
    "pages: ['dns', 'idsips', 'vpn']",
    "pages: ['network', 'system', 'tetragon', 'logs']",
    "aria-label=\"Navegação principal\"",
    ":aria-current=\"activePage === page ? 'page' : undefined\"",
    "aria-label=\"Fechar navegação\"",
    "const logoPath = '/secentral-logo.png'",
    'class="shell-sidebar-account"',
    'id="shell-account-popover"',
    'Configurações',
    'Encerrar sessão',
  ], 'sidebar agrupada e acessível')
  includesAll(topbar, [
    'id="shell-navigation-toggle"',
    'class="shell-breadcrumb"',
    'id="shell-theme-toggle"',
    'class="shell-clock"',
    'id="shell-system-toggle"',
    'id="shell-system-popover"',
    "{ label: 'Versão', value: props.versionLabel || 'v—' }",
    "{ label: 'Proteção', value: props.modeLabel || '—' }",
    "{ label: 'Hostname', value: props.hostname || '—' }",
    "{ label: 'Sistema', value: props.osName || 'Linux' }",
    'id="shell-health-popover"',
    "label: 'Net-Daemon'",
    "document.addEventListener('pointerdown', handleDocumentPointer)",
    '@keydown.esc="closeMenus"',
  ], 'topbar contextual e operacional')
  assert.ok(!topbar.includes('shell-page-icon'), 'topbar não deve repetir o ícone da página antes do título')
  const topbarOrder = [
    'id="shell-theme-toggle"',
    'class="shell-clock"',
    'class="shell-popover-anchor shell-system-anchor"',
    'class="shell-popover-anchor shell-health-anchor"',
  ].map((needle) => topbar.indexOf(needle))
  assert.ok(
    topbarOrder.every((index) => index >= 0)
      && topbarOrder.every((index, position) => position === 0 || topbarOrder[position - 1] < index),
    'topbar deve ordenar tema, relógio, sistema/proteção e saúde operacional',
  )
  includesAll(registry, [
    'section: string',
    'description: string',
    "vpn: {",
  ], 'metadados contextuais das páginas')
})

await check('Primeiro acesso é bloqueado globalmente e novos usuários podem receber senha aleatória', async () => {
  const shell = await read('webui/src/app/AppShell.vue')
  const modal = await read('webui/src/app/FirstLoginPasswordModal.vue')
  const settings = await read('webui/src/features/settings/SettingsView.vue')
  const password = await read('webui/src/features/settings/password.ts')
  const store = await read('internal/store/users.go')
  const sourceIndex = await read('webui/index.html')
  const deployedIndex = await read('cmd/manager/web/app/index.html')
  const compatibilityRuntime = await read('cmd/manager/web/app/generated/security-onboarding.js')

  includesAll(shell, [
    'await fetchCurrentSession()',
    'firstLoginRequired.value = session.mustChangePassword',
    'if (!session.mustChangePassword) startShellRuntime()',
    '<FirstLoginPasswordModal',
    'v-if="sessionReady && firstLoginRequired"',
    'v-else-if="!firstLoginRequired"',
  ], 'gate global de primeiro acesso')
  includesAll(modal, [
    'aria-modal="true"',
    'await changeCurrentPassword(',
    'await logoutCurrentSession()',
    'Alterar senha e continuar',
    '@keydown.esc.prevent',
  ], 'modal obrigatório de primeiro acesso')
  includesAll(settings, [
    'generateTemporaryPassword()',
    'Gerar senha aleatória',
    'generatedPassword',
    'O usuário será obrigado a substituí-la no primeiro acesso.',
  ], 'criação de usuário com senha temporária')
  includesAll(password, [
    'globalThis.crypto.getRandomValues',
    'const chars = [pick(LOWER), pick(UPPER), pick(DIGITS), pick(SYMBOLS)]',
    'export function generateTemporaryPassword(length = 20)',
  ], 'gerador criptograficamente seguro')
  includesAll(store, [
    'CreateSettingsUser',
    'VALUES(?,?,?,?,?,?,?,1,1)',
    'ResetUserPassword',
    'return s.updateUserPassword(id, hash, true)',
  ], 'persistência de troca obrigatória')
  includesAll(sourceIndex, [
    'name="secentral-native-first-login-gate"',
    'href="/generated/security-onboarding.css"',
    'src="/generated/security-onboarding.js"',
  ], 'marcador do gate nativo no frontend-fonte')
  includesAll(deployedIndex, [
    'name="secentral-native-first-login-gate"',
    'href="/app/generated/security-onboarding.css"',
    'src="/app/generated/security-onboarding.js"',
  ], 'gate nativo e runtime de compatibilidade do bundle implantado')
  includesAll(compatibilityRuntime, [
    "const GATE_ID = 'secentral-first-login-gate'",
    'NATIVE_GATE_SELECTOR',
    'if (document.querySelector(NATIVE_GATE_SELECTOR)) return;',
    "nativeFetch('/api/settings/session/password'",
    'Gerar senha aleatória',
    'window.crypto.getRandomValues',
  ], 'compatibilidade do primeiro acesso no bundle implantado')
  assert.ok(!compatibilityRuntime.includes("document.createElement('style')"), 'runtime de primeiro acesso deve respeitar style-src sem CSS inline')
  assert.ok(!compatibilityRuntime.includes('installStyles'), 'runtime de primeiro acesso não deve depender de injeção de estilo')
})

await check('Navegação registra e remove listener de hash', async () => {
  const source = await read('webui/src/app/useAppNavigation.ts')
  includesAll(source, ["window.addEventListener('hashchange', syncFromLocation)", "window.removeEventListener('hashchange', syncFromLocation)", "window.location.hash = `/${route}`"], 'navegação')
})

await check('Conexões encerra polling, observer, gráficos e timers', async () => {
  const source = await read('webui/src/features/connections/useConnections.ts')
  const charts = await read('webui/src/features/connections/useConnectionChart.ts')
  includesAll(source, ['window.setInterval', 'window.clearInterval', 'activeObserver?.disconnect()', 'onBeforeUnmount(() =>', 'window.clearTimeout(toastTimer)'], 'Conexões lifecycle')
  includesAll(charts, ['onBeforeUnmount(() =>', 'window.cancelAnimationFrame', 'destroyCharts()', '.destroy()'], 'gráficos de Conexões')
})

await check('Dashboard encerra stream, polling, observer, gráficos e timers', async () => {
  const source = await read('webui/src/features/dashboard/useDashboard.ts')
  const charts = await read('webui/src/features/dashboard/useDashboardCharts.ts')
  includesAll(source, ['onBeforeUnmount(() =>', 'activeObserver?.disconnect()', 'window.clearInterval(idsAlertsTimer)', 'window.clearTimeout(initialUpdatesTimer)', 'window.clearTimeout(updateFailureTimer)'], 'Dashboard lifecycle')
  includesAll(charts, ['window.cancelAnimationFrame', '.destroy()', 'onBeforeUnmount(() =>'], 'Dashboard charts')
})

await check('Dashboard mantém gráficos fluidos, ajustados e com DNS interativo', async () => {
  const charts = await read('webui/src/features/dashboard/useDashboardCharts.ts')
  const view = await read('webui/src/features/dashboard/DashboardView.vue')
  const runtime = await read('webui/src/features/dashboard/useDashboard.ts')
  const styles = await read('webui/src/features/dashboard/dashboard.css')
  const daemonDns = await read('cmd/netdaemon/suricata_runtime.go')
  const daemonMain = await read('cmd/netdaemon/main.go')
  includesAll(charts, [
    'const LIVE_WINDOW_MS = 60_000',
    'const LIVE_PRESENTATION_DELAY_MS = 2_000',
    'const LIVE_FRAME_RATE = 30',
    'const LIVE_FRAME_INTERVAL_MS = 1000 / LIVE_FRAME_RATE',
    'interface LiveChartPoint',
    'function appendLiveSample',
    'function updateLiveViewport',
    "dns: [true, true, true, true]",
    'toggleDataVisibility(datasetIndex)',
    "type: 'linear'",
    "cubicInterpolationMode: 'monotone'",
    "borderCapStyle: 'round'",
    "borderJoinStyle: 'round'",
    'capBezierPoints: true',
    'autoPadding: false',
    'scale.height = 0',
    'Math.max(0, Math.round(next.drops))',
    'Math.max(0, Math.round(next.passes))',
    'integerTicks: true',
    "grace: '22%'",
    'suggestedMax: 2',
    'requestAnimationFrame(renderFrame)',
  ], 'streaming temporal e séries do Dashboard')
  assert.ok(!charts.includes('applySymmetricBlur'), 'Dashboard não deve suavizar os dados brutos')
  assert.ok(!charts.includes('smoothDiscretePresentation'), 'DNS não deve gerar pseudoamostras fracionárias')
  assert.ok(!charts.includes('SCROLL_INTERVAL'), 'movimento do Dashboard deve ser desacoplado da aquisição')
  assert.ok(!charts.includes('loadYAxisMaximum'), 'escala da carga deve acompanhar os dados')
  includesAll(daemonDns, [
    'const dnsPolicyPollInterval = 2 * time.Second',
    'func (d *Dispatcher) runDNSPolicyCollector',
    'time.NewTicker(dnsPolicyPollInterval)',
    'attachDNSPolicyMetrics is deliberately cache-only',
  ], 'telemetria DNS atualizada fora do get_metrics')
  includesAll(daemonMain, ['go disp.runDNSPolicyCollector(ctx)'], 'ciclo de vida da telemetria DNS')
  includesAll(runtime, [
    'realtimeMetrics',
    'dnsCounterBaseline',
    'dnsBlockedSample = blockedTotal - previousDNSBlockedTotal',
    'dnsAllowedSample = allowedTotal - previousDNSAllowedTotal',
    'drops: dnsBlockedSample',
    'passes: dnsAllowedSample',
  ], 'contagem DNS exata')
  includesAll(view, [
    "toggleChartSeries('dns', 0)",
    "toggleChartSeries('dns', 3)",
  ], 'legenda interativa do DNS')
  includesAll(styles, [
    '.dashboard-dns-donut-card > .card-body',
    '.dashboard-traffic-chart-body > canvas',
    'minmax(0, 1fr)',
    'minmax(0, .90fr)',
    'minmax(0, 1.40fr)',
    '.dashboard-layout-grid.is-compact.is-live',
    'dedicated responsive chart container',
    'flex-direction: column;',
    'flex: 1 1 0;',
    'height: 0;',
    'padding: 0 16px !important',
    'height: 100% !important',
    '.dashboard-dns-donut-chart-container > canvas',
    'z-index: 1;',
    '.dashboard-dns-donut-center',
    'z-index: 0;',
  ], 'encaixe dos gráficos')
})

await check('DNS e Config encerram seus pollings ao desmontar', async () => {
  const dns = await read('webui/src/features/dns/useDns.ts')
  const settings = await read('webui/src/features/settings/useSettings.ts')
  includesAll(dns, ['onBeforeUnmount(() =>', 'window.clearInterval', 'activeObserver?.disconnect()'], 'DNS lifecycle')
  includesAll(settings, ['onBeforeUnmount(() =>', 'window.clearInterval(servicePollTimer)', 'window.removeEventListener'], 'Config lifecycle')
})

await check('Serviços usam rota canônica e preservam detalhe de erro', async () => {
  const services = await read('webui/src/shared/api/managedServices.ts')
  includesAll(services, ['`/api/system/services/${encodeURIComponent(id)}/${encodeURIComponent(action)}`', "{ method: 'POST' }", 'responseErrorMessage'], 'serviços gerenciados')
  assert.ok(!services.includes('systemctl'), 'frontend não deve executar systemctl')
})

await check('Dashboard modela resposta APT stale/warning no código-fonte', async () => {
  const utils = await read('webui/src/features/dashboard/dashboard.utils.ts')
  const behavior = await read('webui/src/features/dashboard/useDashboard.ts')
  const view = await read('webui/src/features/dashboard/components/DashboardUpdatesCard.vue')
  includesAll(utils, ['checkedAt: text(payload.checked_at)', 'refreshed: Boolean(payload.refreshed)', 'stale: Boolean(payload.stale)', 'warning: text(payload.warning)'], 'normalização de updates')
  includesAll(behavior, ['updatesError.value = updates.value.warning', 'if (updatesLoading.value) return'], 'comportamento de updates')
  includesAll(view, ['id="btn-check-updates"', ':disabled="loading"', 'v-if="error"', 'role="alert"'], 'saída de updates')
})

await check('Dashboard pagina logs e isola a animação longa do APT', async () => {
  const dashboard = await read('webui/src/features/dashboard/DashboardView.vue')
  const logs = await read('webui/src/features/dashboard/components/DashboardLogsCard.vue')
  const updates = await read('webui/src/features/dashboard/components/DashboardUpdatesCard.vue')
  includesAll(dashboard, ['<DashboardUpdatesCard', '@check="loadUpdates(true)"'], 'composição do card APT')
  includesAll(logs, [
    'const pageSize = 5',
    'const pageCount = computed',
    'const visibleEvents = computed',
    'Página anterior dos logs',
    'Próxima página dos logs',
  ], 'paginação dos logs')
  includesAll(updates, [
    'let lastRenderedProgress = -1',
    'rounded === lastRenderedProgress',
    'stroke-opacity="0.28"',
  ], 'isolamento e limitação das atualizações visuais do APT')
  assert.ok(!updates.includes('opacity: ['), 'pulso contínuo do APT não deve animar opacity')
})

await check('Gateway separa tráfego WAN/LAN sem alterar o modo Host', async () => {
  const dashboard = await read('webui/src/features/dashboard/useDashboard.ts')
  const charts = await read('webui/src/features/dashboard/useDashboardCharts.ts')
  const view = await read('webui/src/features/dashboard/DashboardView.vue')
  const timeline = await read('webui/src/features/dashboard/types.ts')
  includesAll(dashboard, [
    "gatewayMode.value ? 'WAN total' : 'Download'",
    "gatewayMode.value ? 'LAN total' : 'Upload'",
    'lanRx: lan.rx', 'lanTx: lan.tx', 'visibleInterfaceRows',
    'toggleInterfacesExpanded',
  ], 'modelo WAN/LAN do Dashboard')
  includesAll(charts, [
    "label: 'LAN entrada'", "label: 'LAN saída'",
    'point.lan_rx_mbps', 'point.lan_tx_mbps', 'gatewayMode',
  ], 'séries WAN/LAN do gráfico')
  includesAll(view, [
    'Tráfego WAN × LAN', 'trafficLANRXLabel', 'trafficLANTXLabel',
    'Ver mais ${hiddenInterfaceCount} interface(s)', 'interfaceCountLabel',
  ], 'apresentação compacta de interfaces')
  includesAll(timeline, [
    'lan_rx_mbps', 'lan_tx_mbps', 'lan_traffic_available_samples',
  ], 'contrato histórico WAN/LAN')
})

await check('Conexões preserva paginação, filtros, hostname, processo e CSV', async () => {
  const view = await read('webui/src/features/connections/ConnectionsView.vue')
  const behavior = await read('webui/src/features/connections/useConnections.ts')
  const styles = await read('webui/src/features/connections/connections.css')
  includesAll(view, ['id="conn-search"', 'class="conn-table-pagination"', 'aria-label="Próxima página"', 'Exportar CSV'], 'tela Conexões')
  includesAll(behavior, ['RemoteHost', 'RemoteHostSource', 'RemoteHostConfidence', 'LocalHost', 'ProcessPID', 'ProcessName', 'ProcessUser', 'remote_host', 'process_name'], 'CSV/identidade')
  includesAll(behavior, ['if (loading.value)', 'loadQueued', 'goToPage', 'applyFilters', 'clearFilters'], 'controle funcional de Conexões')
  includesAll(styles, ['#page-connections > *', 'flex: 0 0 auto', '.conn-state-chart-wrap:has(canvas.has-active-slice) .conn-state-chart-total'], 'rolagem e tooltip de Conexões')
})

await check('Conexões expõe cobertura de captura e separa conntrack de NFLOG', async () => {
  const view = await read('webui/src/features/connections/ConnectionsView.vue')
  const behavior = await read('webui/src/features/connections/useConnections.ts')
  const styles = await read('webui/src/features/connections/connections.css')
  includesAll(view, ['Cobertura da captura', 'captureUpdatedLabel', 'captureSignals', 'Bloqueios (NFLOG)', 'Combinar as duas fontes'], 'telemetria visível de Conexões')
  includesAll(behavior, ["source: 'connection'", 'classification_warning', 'lan_prefixes', "label: 'Kernel / conntrack'", "label: 'DNS exato por endpoint'", "label: 'Firewall / NFLOG'"], 'modelo de cobertura de Conexões')
  includesAll(styles, ['.conn-capture-panel', '.conn-capture-grid', '.conn-capture-signal.is-warn'], 'estilo da cobertura de Conexões')
})

await check('Conexões mede DNS apenas em fluxos elegíveis e mostra Anti-Bypass efetivo', async () => {
  const behavior = await read('webui/src/features/connections/useConnections.ts')
  const types = await read('webui/src/features/connections/types.ts')
  const dnsView = await read('webui/src/features/dns/DnsView.vue')
  includesAll(behavior, [
    'function isDNSCorrelationEligible',
    "connection.record_type !== 'connection' || connection.dns_flow",
    "connection.service_port === '53' || connection.service_port === '853'",
    'externalClassicDNSCount',
    'anti_bypass_configured',
    'anti_bypass_ready',
    'DNS clássico foram originalmente dirigidas a resolvedores públicos e capturadas',
  ], 'precisão DNS em Conexões')
  includesAll(types, [
    'anti_bypass_configured?: boolean',
    'anti_bypass_ready?: boolean',
    'anti_bypass_error?: string',
  ], 'contrato de estado Anti-Bypass')
  includesAll(dnsView, [
    'redireciona DNS clássico TCP/UDP 53 da LAN para o Unbound',
    'bloqueia somente o DoT/DoQ encaminhado a servidores externos na porta 853',
    'No modo Gateway, ao ativar, o SECENTRAL abre somente TCP 853 na interface LAN enquanto o Unbound estiver ativo',
    'ao desativar ou parar o serviço, a permissão é removida',
    'O DoT local liberado acima e o DoT upstream do próprio Unbound não são bloqueados',
    'DNS sobre HTTPS usa a porta 443 e exige inteligência de destino adicional',
  ], 'descrição precisa do Anti-Bypass')
})

await check('Unbound bloqueia ação concorrente e trata sucesso/erro', async () => {
  const behavior = await read('webui/src/features/dns/useDns.ts')
  const api = await read('webui/src/features/dns/dns.api.ts')
  const view = await read('webui/src/features/dns/DnsView.vue')
  includesAll(behavior, ['async function startUnbound', 'await startDnsService()', 'if (serviceBusy.value)', 'catch (error)', 'finally'], 'ação Unbound')
  includesAll(api, ["controlManagedService('unbound', 'start')"], 'rota canônica do Unbound')
  includesAll(view, ['id="dns-btn-start"', ':disabled="serviceBusy"', "serviceAction === 'start' ? 'Iniciando…' : 'Iniciar Unbound'"], 'botão Unbound')
})

await check('Config salva hostname por PUT e bloqueia salvamento concorrente', async () => {
  const api = await read('webui/src/features/settings/settings.api.ts')
  const behavior = await read('webui/src/features/settings/useSettings.ts')
  const view = await read('webui/src/features/settings/SettingsView.vue')
  includesAll(api, ["apiFetch('/api/settings/general'", "method: 'PUT'"], 'API Config')
  includesAll(behavior, ['async function saveGeneralConfig', 'if (saving.value)', 'saving.value = true', 'saving.value = false'], 'salvamento Config')
  includesAll(view, ['id="sys-hostname"', 'saveGeneralConfig', ':disabled="s.saving.value'], 'tela Config')
})

await check('Auditoria usa fontes reais, polling cancelável e nenhum dado simulado', async () => {
  const api = await read('webui/src/features/logs/logs.api.ts')
  const behavior = await read('webui/src/features/logs/useLogs.ts')
  const view = await read('webui/src/features/logs/LogsView.vue')
  const presentation = await read('webui/src/features/logs/auditPresentation.ts')
  includesAll(api, ["apiFetch(`/api/audit/overview?${params.toString()}`", 'responseErrorMessage'], 'API Auditoria')
  includesAll(behavior, ['window.setInterval', 'window.clearInterval(refreshTimer)', 'controller?.abort()', 'exportCSV', 'if (!paused.value'], 'lifecycle Auditoria')
  includesAll(view, ['data-feature-status="completed"', 'Ações administrativas, eventos dos serviços', 'Linha do tempo', 'Saúde dos serviços'], 'tela Auditoria')
  assert.ok(!behavior.includes('Math.random'), 'Auditoria não deve fabricar eventos')
  assert.ok(!behavior.includes('logs.mock'), 'Auditoria não deve consumir o mock legado')
  includesAll(presentation, ['auditEventPresentation', 'Visão geral da Auditoria atualizada', 'rawMessage'], 'apresentação semântica da Auditoria')
})

await check('Tetragon usa diagnóstico e eventos reais sem expor gRPC ou mockup', async () => {
  const view = await read('webui/src/features/tetragon/TetragonView.vue')
  const behavior = await read('webui/src/features/tetragon/useTetragon.ts')
  const api = await read('webui/src/features/tetragon/tetragon.api.ts')
  const daemon = await read('cmd/netdaemon/tetragon.go')
  includesAll(view, ['data-feature-status="completed"', 'Iniciar observação', 'Teste eBPF temporário', 'Detalhe redigido'], 'tela Tetragon')
  includesAll(behavior, ['fetchTetragonOverview', 'fetchTetragonEvents', 'controlManagedService(\'tetragon\'', 'saveGeneralSettings', 'setPolicy', 'modeCandidate', 'window.clearInterval(refreshTimer)'], 'lifecycle Tetragon')
  includesAll(api, ["apiFetch('/api/tetragon/overview')", '`/api/tetragon/events?${params.toString()}`', "apiFetch('/api/tetragon/probe'", '/api/tetragon/policies/'], 'API Tetragon')
  includesAll(daemon, ['unix.O_NOFOLLOW', 'redactTetragonText', 'maxTetragonLogReadBytes', 'runTetragonProbe'], 'proteções Tetragon')
  assert.ok(!view.includes('MOCKUP'), 'Tetragon não pode identificar eventos reais como mockup')
  assert.ok(!view.includes('tetragonDemoEvents'), 'Tetragon não pode consumir eventos demonstrativos')
})

await check('Assets compilados carregam entrypoint e dez chunks de página', async () => {
  const appDir = path.join(root, 'cmd/manager/web/app')
  const index = await readFile(path.join(appDir, 'index.html'), 'utf8')
  assert.match(index, /assets\/index\.js/, 'entrypoint do frontend não encontrado')
  const names = await readdir(path.join(appDir, 'assets'))
  const expected = ['DashboardView', 'FirewallView', 'NatView', 'ConnectionsView', 'DnsView', 'IdsIpsView', 'SecurityView', 'NetworkView', 'SettingsView', 'LogsView']
  for (const prefix of expected) assert.ok(names.some((name) => name.startsWith(`${prefix}-`) && name.endsWith('.js')), `chunk ausente: ${prefix}-*.js`)
})


await check('Central de Segurança usa subguias locais reativas sem alterar a rota principal', async () => {
  const navigation = await read('webui/src/features/security/useSecurityNavigation.ts')
  const view = await read('webui/src/features/security/SecurityView.vue')
  const index = await read('cmd/manager/web/app/index.html')
  const { name: embeddedName, source: embedded } = await builtAsset('SecurityView')
  const entry = await read('cmd/manager/web/app/assets/index.js')
  includesAll(navigation, ['activeSection.value = section', 'SECURITY_SECTION_EVENT', "window.history.replaceState(null, '', '#/security')"], 'navegação Segurança')
  assert.ok(!navigation.includes('window.history.pushState'), 'subguias Segurança não devem criar histórico/URL própria')
  includesAll(view, ['type="button"', 'data-security-ui-revision="security-nav-6"'], 'tabs Segurança')
  assert.ok(!view.includes('securityNav.sectionURL'), 'tabs Segurança não devem ser links de hash')
  includesAll(index, ['/app/assets/index.js', '/app/assets/index-'], 'bootstrap Segurança')
  includesAll(entry, ['assets/SecurityView-', embeddedName], 'preload Segurança')
  includesAll(embedded, ['/api/security/chkrootkit/overview', '/api/security/lynis/overview', 'data-security-ui-revision'], 'asset Segurança implantado')
  assert.ok(!embedded.includes('window.history.pushState'), 'asset Segurança implantado não deve alterar URL entre subguias')
  includesAll(await read('webui/src/features/security/ChkrootkitView.vue'), ['openHistoryRun', "activeTab.value = 'summary'"], 'histórico chkrootkit fonte')
  assert.ok(entry.includes('SecurityView-'), 'entrada deve importar o chunk versionado da Central de Segurança')
})

await check('Assets implantados preservam campos stale/warning do Dashboard', async () => {
  const assetDir = path.join(root, 'cmd/manager/web/app/assets')
  const names = (await readdir(assetDir)).filter((name) => name.endsWith('.js'))
  const combined = (await Promise.all(names.map((name) => readFile(path.join(assetDir, name), 'utf8')))).join('\n')
  includesAll(combined, ['checked_at', 'refreshed', 'stale', 'warning'], 'bundle de atualizações')
})

const failed = results.filter((item) => !item.ok)
console.log(`Frontend functional contracts: ${results.length - failed.length}/${results.length} checks passed`)
if (failed.length) process.exitCode = 1
