#!/usr/bin/env node
// Gera as capturas de docs/screenshots a partir da interface embutida, com
// dados fictícios (endereços das faixas de documentação RFC 5737 e RFC 1918).
// Nenhum serviço do SECENTRAL é consultado, portanto nada real aparece.
//
// Uso: node tools/visual/capture-screenshots.mjs [diretório de saída]

import { spawn, spawnSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import http from 'node:http'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const output = path.resolve(process.argv[2] || path.join(root, 'docs/screenshots'))
const viewport = { width: 1600, height: 1000 }

const shots = [
  { file: 'dashboard.png', route: 'dashboard', selector: '#page-dashboard', period: 'Última 1 hora' },
  { file: 'dashboard-claro.png', route: 'dashboard', selector: '#page-dashboard', theme: 'modern-light', period: 'Última 1 hora' },
  { file: 'firewall.png', route: 'firewall', selector: '#page-firewall' },
  { file: 'rede.png', route: 'network', selector: '#page-network' },
  { file: 'dns.png', route: 'dns', selector: '#page-dns' },
  { file: 'conexoes.png', route: 'connections', selector: '#page-connections' },
  { file: 'vpn.png', route: 'vpn', selector: '#page-vpn' },
  { file: 'seguranca.png', route: 'security', selector: '#page-security' },
]

// Runs in the page, after the behavior-test fixture and before the Vue entry.
function demoData() {
  const state = window.__SECENTRAL_TEST__
  const baseFetch = window.fetch
  const minute = 60_000
  const iso = (ago) => new Date(Date.now() - ago).toISOString()
  const wave = (index, period, phase = 0) => (Math.sin(index / period + phase) + 1) / 2
  state.mode = 'gateway'
  state.dnsStatus = 'active'
  state.dnsBlockedTotal = 1284
  state.dnsAllowedTotal = 18316

  const rule = (id, priority, name, description, chain, protocol, src, dst, port, action, match = '') => ({
    id, priority, name, description, chain, family: 'any', protocol, src_addr: src, dst_addr: dst,
    src_port: '', dst_port: port, action, enabled: true, created_at: iso(9e8), updated_at: iso(8e8),
    created_by: match ? 'system' : 'admin', system_match: match,
  })
  const iface = (index, name, kind, ipv4, extra = {}) => ({
    name, index, kind, status: 'up', admin_up: true, carrier: true, mtu: 1500,
    mac: `02:00:00:00:00:0${index}`, ipv4: [ipv4], ipv6: [], speed_mbps: 1000, duplex: 'full', wireless: false,
    rx_bytes: 48e9 / index, tx_bytes: 19e9 / index, rx_packets: 41e6, tx_packets: 23e6, rx_errors: 0, tx_errors: 0,
    route_count: 2, default_ipv4: index === 2, default_ipv6: false, ...extra,
  })
  const profile = (name, role, label) => ({
    name, role, display_name: label, link_managed: role !== 'wan', admin_up: true, mtu: 1500,
    address_mode: role === 'wan' ? 'system' : 'static', ipv4: [], ipv6: [],
  })
  const device = (n, hostname, type, network) => ({
    mac: `02:00:00:00:01:0${n}`, hostname, custom_name: '', vendor: '', device_type: type, interface: network,
    ipv4: network === 'lan0' ? `192.168.50.${100 + n}` : `192.168.60.${100 + n}`, ipv6: [], source: 'dhcp',
    confidence: 'high', first_seen: iso(9e8), last_seen: iso(n * minute), online: true,
  })
  const devices = [
    device(1, 'notebook-financeiro', 'laptop', 'lan0'), device(2, 'impressora-recepcao', 'printer', 'lan0'),
    device(3, 'servidor-arquivos', 'server', 'lan0'), device(4, 'celular-visitante', 'phone', 'lan0.20'),
  ]
  const event = (n, domain, blocked) => ({
    client_ip: `192.168.50.${100 + (n % 4)}`, domain, query_type: 1, response_code: blocked ? 3 : 0, blocked,
    action: blocked ? 'nxdomain' : 'allowed', transport: 'udp', observed_at: iso(n * 7000),
  })

  const replies = {
    '/api/dashboard/timeline': () => ({
      from: iso(60 * minute), to: iso(0), bucket_seconds: 60, sample_interval_seconds: 30, security_source: 'unbound-rpz',
      points: Array.from({ length: 60 }, (_, i) => ({
        timestamp: iso((60 - i) * minute), samples: 2, cpu_percent: 9 + 14 * wave(i, 5), memory_percent: 31 + 4 * wave(i, 11),
        disk_percent: 19, rx_mbps: 42 + 88 * wave(i, 6), tx_mbps: 11 + 26 * wave(i, 7, 1), traffic_available_samples: 2,
        rx_bytes: 5e8, tx_bytes: 15e7, lan_rx_mbps: 12 + 24 * wave(i, 7, 1), lan_tx_mbps: 40 + 84 * wave(i, 6),
        lan_traffic_available_samples: 2, lan_rx_bytes: 15e7, lan_tx_bytes: 5e8, disk_read_mbps: 2 * wave(i, 4),
        disk_write_mbps: 1.4 * wave(i, 3), conntrack_total: 180 + 90 * wave(i, 8), dns_available_samples: 2,
        dns_blocked: Math.round(8 + 20 * wave(i, 5, 2)), dns_allowed: Math.round(190 + 160 * wave(i, 6)),
      })),
    }),
    '/api/firewall/rules': () => ({ rules: [
      rule('def-lo', 1, 'Loopback', 'Tráfego interno do sistema', 'input', 'any', 'any', 'any', '', 'pass', 'loopback'),
      rule('def-est', 2, 'Conexões estabelecidas', 'Respostas de conexões já autorizadas', 'input', 'any', 'any', 'any', '', 'pass', 'established_related'),
      rule('def-web', 10, 'Acesso ao painel web', 'Somente pela interface de gerenciamento', 'input', 'tcp', 'any', 'any', '1699', 'pass', 'management_interface'),
      rule('r-ssh', 20, 'SSH da administração', 'Estações da equipe de TI', 'input', 'tcp', '192.168.50.0/24', 'any', '22', 'pass'),
      rule('r-web', 30, 'Navegação da LAN', 'HTTP e HTTPS para a Internet', 'forward', 'tcp', '192.168.50.0/24', 'any', '80,443', 'pass'),
      rule('r-guest', 40, 'Visitantes sem acesso à LAN', 'Isola a VLAN 20', 'forward', 'any', '192.168.60.0/24', '192.168.50.0/24', '', 'drop'),
      rule('r-smtp', 50, 'Bloquear SMTP direto', 'Evita envio de spam por estações', 'forward', 'tcp', '192.168.50.0/24', 'any', '25', 'reject'),
    ] }),
    '/api/network/overview': () => ({
      mode: 'gateway', observed_at: iso(0),
      interfaces: [
        iface(2, 'wan0', 'physical', '203.0.113.10/29'), iface(3, 'lan0', 'physical', '192.168.50.1/24'),
        iface(4, 'lan0.20', 'vlan', '192.168.60.1/24', { parent: 'lan0', vlan_id: 20 }),
      ],
      interface_profiles: { wan0: profile('wan0', 'wan', 'Internet'), lan0: profile('lan0', 'lan', 'Rede interna'), 'lan0.20': profile('lan0.20', 'vlan', 'Visitantes') },
      kernel_routes: [], managed_routes: [], managed_gateways: [], gateway_status: [],
      configured_vlans: [{ name: 'lan0.20', parent: 'lan0', vlan_id: 20, mtu: 1500, ipv4: ['192.168.60.1/24'], ipv6: [], admin_up: true }],
      configured_links: [], devices, device_stats: { total: 4, online: 4, ipv4: 4, ipv6: 0, identified: 4, low_confidence: 0 },
      dhcp: { service_status: 'active', config: { enabled: true, dns: [], reservations: [], scopes: [] } },
    }),
    '/api/dns/events': () => ({ available: true, running: true, streams: 1, source: 'dnstap', events: [
      event(1, 'www.example.com', false), event(2, 'ads.example.net', true), event(3, 'intranet.example.org', false),
      event(4, 'tracker.example.net', true), event(5, 'cdn.example.com', false), event(6, 'mail.example.org', false),
    ] }),
    '/api/dns/stats': () => ({ available: true, queries_total: 19600, hit_rate_pct: 70, cache_hits: 13720, cache_misses: 5880, blocked: 1284, allowed: 18316, policy_domains: 214380 }),
  }

  const clean = (text) => text.replaceAll('secentral-test', 'secentral-demo').replace(/-test\b/g, '')
  window.fetch = async (url, options = {}) => {
    const { pathname } = new URL(String(url), location.origin)
    const reply = String(options.method || 'GET').toUpperCase() === 'GET' && replies[pathname]
    let text = reply ? JSON.stringify(reply()) : await (await baseFetch(url, options)).text()
    if (pathname === '/api/vpn/overview') text = JSON.stringify({ ...JSON.parse(text), operating_mode: 'gateway', remote_access_ready: true, firewall_ready: true })
    return new Response(clean(text), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }

  const gatewayInterface = (name, role, ipv4, rx, tx) => ({
    name, role, ipv4, ipv6: [], mac: '02:00:00:00:00:02', up: true, rx_bytes: 48e9, tx_bytes: 19e9, rx_drops: 0, tx_drops: 0,
    rx_pps: 9200, tx_pps: 5100, rx_mbps: rx, tx_mbps: tx, peak_rx_mbps_1h: 130, speed_mbps: 1000,
  })
  const BaseEventSource = window.EventSource
  let tick = 0
  window.EventSource = class extends BaseEventSource {
    set onmessage(handler) {
      this.handler = (message) => {
        const data = JSON.parse(clean(message.data))
        tick += 1
        const rx = 64 + 50 * wave(tick, 3)
        const tx = 18 + 15 * wave(tick, 4, 1)
        Object.assign(data.payload, {
          gateway: '203.0.113.9', uptime_s: 1_296_000, cpu_percent: 11 + 9 * wave(tick, 4), mem_used_mb: 2560, mem_total_mb: 8192, mem_percent: 31.2, lan_clients: 4,
          interfaces: [gatewayInterface('wan0', 'wan', '203.0.113.10/29', rx, tx), gatewayInterface('lan0', 'lan', '192.168.50.1/24', tx, rx)],
        })
        handler({ data: JSON.stringify(data) })
      }
    }
    get onmessage() { return this.handler }
  }
}

function findBrowser() {
  for (const name of [process.env.CHROMIUM_BIN, 'chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable'].filter(Boolean)) {
    const found = spawnSync('sh', ['-c', 'command -v "$1"', 'sh', name], { encoding: 'utf8' })
    if (found.status === 0) return found.stdout.trim()
  }
  throw new Error('Chromium/Chrome não encontrado; defina CHROMIUM_BIN.')
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

async function waitUntil(probe, label, timeout = 15_000) {
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    const value = await probe().catch(() => null)
    if (value) return value
    await sleep(100)
  }
  throw new Error(`tempo esgotado: ${label}`)
}

const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.ico': 'image/x-icon', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' }

const prepared = spawnSync(process.execPath, [path.join(root, 'webui/tools/behavior/run-browser-tests.mjs'), '--prepare-fixture-only'], { encoding: 'utf8' })
const fixture = prepared.stdout.match(/Behavior fixture kept at (.+)/)?.[1]?.trim()
if (!fixture) throw new Error(`fixture não preparada: ${prepared.stderr}`)
const profile = await mkdtemp(path.join(tmpdir(), 'secentral-shots-'))
let browser, server
try {
  const mock = path.join(fixture, 'app/behavior-mock.js')
  await writeFile(mock, `${await readFile(mock, 'utf8')}\n;(${demoData})()\n`)
  server = http.createServer(async (request, response) => {
    const file = path.join(fixture, path.normalize(new URL(request.url, 'http://localhost').pathname))
    try {
      const body = await readFile(file)
      response.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' }).end(body)
    } catch { response.writeHead(404).end() }
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${server.address().port}`

  browser = spawn(findBrowser(), ['--headless=new', '--no-sandbox', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], { stdio: 'ignore' })
  const port = await waitUntil(async () => (await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0], 'inicialização do navegador')
  const target = await waitUntil(async () => (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((item) => item.type === 'page'), 'página do navegador')
  const socket = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject })
  let sequence = 0
  const pending = new Map()
  socket.onmessage = ({ data }) => { const message = JSON.parse(data); pending.get(message.id)?.(message); pending.delete(message.id) }
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    pending.set(++sequence, (message) => message.error ? reject(new Error(message.error.message)) : resolve(message.result))
    socket.send(JSON.stringify({ id: sequence, method, params }))
  })
  const evaluate = async (expression) => (await send('Runtime.evaluate', { expression, returnByValue: true })).result.value

  await send('Emulation.setDeviceMetricsOverride', { ...viewport, deviceScaleFactor: 1, mobile: false })
  await mkdir(output, { recursive: true })
  await send('Page.navigate', { url: `${origin}/app/behavior-health.html` })
  await sleep(300)
  for (const [index, shot] of shots.entries()) {
    await evaluate(`localStorage.setItem('secentral.theme', ${JSON.stringify(shot.theme || 'modern-dark')})`)
    await send('Page.navigate', { url: `${origin}/app/index.html?shot=${index}#/${shot.route}` })
    await waitUntil(() => evaluate(`location.search === '?shot=${index}' && Boolean(document.querySelector(${JSON.stringify(shot.selector)}))`), shot.file)
    if (shot.period) {
      // The period selector is the second themed select of the Dashboard bar.
      const choose = (selector, text) => evaluate(`(() => { const item = Array.from(document.querySelectorAll(${JSON.stringify(selector)})).find((node) => node.textContent.trim() === ${JSON.stringify(text)}); item?.click(); return Boolean(item) })()`)
      await waitUntil(() => choose('#page-dashboard button', 'Ao vivo'), 'seletor de período')
      await waitUntil(() => choose('[role="option"]', shot.period), shot.period)
    }
    for (let step = 0; step < 25; step += 1) { await evaluate('window.__SECENTRAL_TEST__.emitMetrics()'); await sleep(100) }
    const { data } = await send('Page.captureScreenshot', { format: 'png' })
    await writeFile(path.join(output, shot.file), Buffer.from(data, 'base64'))
    console.log(path.join(output, shot.file))
  }
  socket.close()
} finally {
  server?.close()
  if (browser) { const exited = new Promise((resolve) => browser.once('exit', resolve)); browser.kill(); await exited }
  await rm(profile, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 })
  await rm(fixture, { recursive: true, force: true })
}
