'use strict'

const http = require('node:http')
const fs = require('node:fs')
const path = require('node:path')

const host = '127.0.0.1'
const port = 4177
const webRoot = path.resolve(__dirname, '../../cmd/manager/web')
const sseClients = new Set()
const dashboardMode = process.env.SECENTRAL_E2E_MODE === 'host' ? 'host' : 'gateway'

const contentTypes = Object.freeze({
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
})

const csp = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ')

function securityHeaders(contentType = 'application/json; charset=utf-8') {
  return {
    'Cache-Control': 'no-store',
    'Content-Security-Policy': csp,
    'Content-Type': contentType,
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  }
}

function json(response, status, payload, extraHeaders = {}) {
  response.writeHead(status, { ...securityHeaders(), ...extraHeaders })
  response.end(JSON.stringify(payload))
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    let body = ''
    request.setEncoding('utf8')
    request.on('data', (chunk) => {
      body += chunk
      if (body.length > 16 * 1024) reject(new Error('request body too large'))
    })
    request.on('end', () => resolve(body))
    request.on('error', reject)
  })
}

function safeWebPath(urlPath) {
  let relativePath
  if (urlPath === '/' || urlPath === '/login.html') relativePath = 'login.html'
  else if (urlPath === '/favicon.ico') return null
  else relativePath = urlPath.replace(/^\//, '')
  const candidate = path.resolve(webRoot, relativePath)
  return candidate.startsWith(`${webRoot}${path.sep}`) ? candidate : null
}

function serveFile(response, filePath) {
  fs.readFile(filePath, (error, content) => {
    if (error) {
      json(response, error.code === 'ENOENT' ? 404 : 500, { error: 'asset unavailable' })
      return
    }
    const contentType = contentTypes[path.extname(filePath)] || 'application/octet-stream'
    response.writeHead(200, securityHeaders(contentType))
    response.end(content)
  })
}

function sessionPayload() {
  return {
    userId: 'playwright-user',
    username: 'operador',
    role: 'operator',
    ip: host,
    browser: 'Playwright',
    expiresIn: '5 min',
    idleTimeout: '15 min sem atividade',
    idleTimeoutSeconds: 900,
    loginTime: new Date().toISOString(),
    mustChangePassword: false,
  }
}

function metricsPayload() {
  const gatewayInterfaces = [
    {
      name: 'wlp2s0', role: 'wan', ipv4: '172.16.50.43/24', ipv6: [],
      mac: '00:00:00:00:00:01', up: true, rx_bytes: 4900000, tx_bytes: 2100000,
      rx_pps: 34, tx_pps: 21, rx_mbps: 12.4, tx_mbps: 4.8, speed_mbps: 1000,
    },
    {
      name: 'enp43s0', role: 'lan', ipv4: '192.168.10.1/24', ipv6: [],
      mac: '00:00:00:00:00:02', up: true, rx_bytes: 2300000, tx_bytes: 5100000,
      rx_pps: 18, tx_pps: 30, rx_mbps: 4.2, tx_mbps: 11.8, speed_mbps: 1000,
    },
  ]
  const hostInterfaces = [{
    ...gatewayInterfaces[0],
    name: 'eno1',
    role: 'host',
    ipv4: '192.168.10.110/24',
  }]
  return {
    cpu_percent: 18.4,
    cpu_cores: 8,
    cpu_temp: 48,
    mem_used_mb: 3860,
    mem_total_mb: 16000,
    mem_percent: 24.1,
    disk_used_gb: 82,
    disk_total_gb: 512,
    disk_percent: 16,
    disk_read_mbps: 1.8,
    disk_write_mbps: 0.7,
    uptime_s: 92840,
    interfaces: dashboardMode === 'host' ? hostInterfaces : gatewayInterfaces,
    conntrack: { total: 184, max: 262144, tcp: 126, udp: 58 },
    services: {},
    mode: dashboardMode,
    gateway: '172.16.50.1',
    dns: '127.0.0.1',
    hostname: 'secentral-playwright',
    os_name: 'Debian GNU/Linux 13',
    kernel_version: 'test',
    process_health: [
      { name: 'secentral-manager', pid: 1101, active: true, cpu_percent: 0.4, mem_mb: 42 },
      { name: 'secentral-netdaemon', pid: 1102, active: true, cpu_percent: 0.6, mem_mb: 58 },
      { name: 'nftables', pid: 0, active: true, cpu_percent: 0, mem_mb: 0 },
      { name: 'unbound', pid: 1103, active: true, cpu_percent: 0.2, mem_mb: 76 },
      { name: 'suricata', pid: 1104, active: true, cpu_percent: 2.1, mem_mb: 214 },
      { name: 'secentral-dhcp', pid: 1105, active: dashboardMode === 'gateway', cpu_percent: 0.1, mem_mb: 9 },
      { name: 'networking', pid: 0, active: true, cpu_percent: 0, mem_mb: 0 },
    ],
    dns_policy: {
      available: true,
      source: 'unbound-rpz',
      queries_total: 3280,
      blocked_total: 42,
      allowed_total: 3238,
      blocked_rate: 1.3,
      allowed_rate: 98.7,
    },
    timestamp_ms: Date.now(),
  }
}

async function handleAPI(request, response, url) {
  if (request.method === 'POST' && url.pathname === '/api/auth/login') {
    try {
      const credentials = JSON.parse(await readBody(request))
      if (credentials.username === 'bloqueado') {
        json(response, 429, { error: 'rate limited' }, { 'Retry-After': '120' })
        return
      }
      if (credentials.username === 'operador' && credentials.password === 'SenhaForte!123') {
        json(response, 200, {
          ok: true,
          access_expires_in: 300,
          idle_timeout_seconds: 900,
        }, {
          'Set-Cookie': 'secentral_test_session=active; HttpOnly; SameSite=Strict; Path=/',
        })
        return
      }
      json(response, 401, { error: 'invalid credentials' })
    } catch {
      json(response, 400, { error: 'invalid request' })
    }
    return
  }
  if (request.method === 'POST' && url.pathname === '/api/auth/activity') {
    json(response, 200, { active: true, idle_timeout_seconds: 900 })
    return
  }
  if (request.method === 'POST' && url.pathname === '/api/auth/logout') {
    json(response, 200, { ok: true })
    return
  }
  if (request.method === 'POST' && url.pathname === '/api/auth/refresh') {
    json(response, 401, { error: 'session unavailable', code: 'session_expired' })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/session') {
    json(response, 200, sessionPayload())
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/system') {
    json(response, 200, {
      hostname: 'secentral-playwright', osName: 'Debian GNU/Linux',
      kernelVersion: 'test', arch: 'amd64', uptime: '1 min',
      cpuModel: 'test', goVersion: 'test', version: 'v0.1.0-dev',
    })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/general') {
    json(response, 200, {
      mode: 'gateway',
      hostname: 'secentral-playwright',
      domain: 'lan',
      language: 'pt-BR',
      timezone: 'America/Porto_Velho',
      retentionDays: 30,
      wanInterface: 'wlp2s0',
      lanInterface: 'enp43s0',
      runtimeWanInterface: 'wlp2s0',
      runtimeLanInterface: 'enp43s0',
      interfaceAssignmentSource: 'profile',
      networkReady: true,
      networkSynchronized: true,
      restartRequired: false,
      applied: [],
    })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/components') {
    json(response, 200, { components: [] })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/kernel') {
    json(response, 200, { params: [] })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/system/services') {
    json(response, 200, { services: [] })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/users') {
    json(response, 200, { users: [] })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/settings/backup') {
    json(response, 200, { lastBackup: null, lastRestore: null, backupSize: null })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/metrics') {
    json(response, 200, metricsPayload())
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/dashboard/timeline') {
    json(response, 200, {
      from: new Date(Date.now() - 15 * 60_000).toISOString(),
      to: new Date().toISOString(),
      bucket_seconds: 60,
      sample_interval_seconds: 30,
      security_source: 'unbound-rpz',
      points: [],
    })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/system/updates') {
    json(response, 200, {
      total: 0, security: 0, kernel: 'test', packages: [],
      checked_at: new Date().toISOString(), refreshed: true, stale: false,
    })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/ids/alerts') {
    json(response, 200, {
      since: new Date(Date.now() - 15 * 60_000).toISOString(),
      until: new Date().toISOString(),
      total: 0,
      period_total: 0,
      period_blocked: 0,
      period_alerted: 0,
      limit: Number(url.searchParams.get('limit') || 10),
      offset: 0,
      alerts: [],
      files_read: 1,
    })
    return
  }
  if (request.method === 'GET' && url.pathname === '/api/audit/overview') {
    const requestedLevel = url.searchParams.get('level') || 'all'
    const now = Date.now()
    const candidates = [
      {
        id: 'audit-error-1', timestamp: new Date(now - 4 * 60_000).toISOString(),
        source: 'journal', level: 'error', service: 'unbound', category: 'service',
        message: 'Falha ao recarregar a política local do Unbound.',
      },
      {
        id: 'audit-warning-1', timestamp: new Date(now - 11 * 60_000).toISOString(),
        source: 'panel', level: 'warning', service: 'netdaemon', category: 'command',
        action: 'network.interface.update', outcome: 'failure',
        message: 'A alteração da interface de rede exigiu reversão.',
      },
    ]
    const events = candidates.filter((event) => requestedLevel === 'all' || event.level === requestedLevel)
    json(response, 200, {
      generatedAt: new Date().toISOString(), events, services: [],
      summary: {
        totalEvents: events.length,
        errors: events.filter((event) => event.level === 'error').length,
        warnings: events.filter((event) => event.level === 'warning').length,
        panelActions: 0, servicesActive: 0, servicesTotal: 0,
      },
      integrity: { verified: true, checked: events.length },
      sources: {
        panel: { available: true }, journal: { available: true },
        services: { available: true }, integrity: { available: true },
      },
    })
    return
  }
  if (url.pathname === '/api/ws/metrics') {
    response.writeHead(200, {
      ...securityHeaders('text/event-stream; charset=utf-8'),
      Connection: 'keep-alive',
    })
    response.write(`data: ${JSON.stringify({ payload: metricsPayload(), ts: Date.now() })}\n\n`)
    sseClients.add(response)
    request.on('close', () => sseClients.delete(response))
    return
  }
  json(response, 503, { error: 'endpoint intentionally unavailable in isolated browser test' })
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url || '/', `http://${host}:${port}`)
  if (url.pathname === '/healthz') {
    response.writeHead(204, securityHeaders('text/plain; charset=utf-8'))
    response.end()
    return
  }
  if (url.pathname.startsWith('/api/')) {
    await handleAPI(request, response, url)
    return
  }
  if (url.pathname === '/favicon.ico') {
    response.writeHead(204, securityHeaders('image/x-icon'))
    response.end()
    return
  }
  const filePath = safeWebPath(url.pathname)
  if (!filePath) {
    json(response, 404, { error: 'not found' })
    return
  }
  if (url.pathname === '/app' || url.pathname === '/app/') {
    serveFile(response, path.join(webRoot, 'app/index.html'))
    return
  }
  serveFile(response, filePath)
})

server.listen(port, host, () => {
  process.stdout.write(`SECENTRAL login test server listening on http://${host}:${port}\n`)
})

function close() {
  for (const response of sseClients) response.end()
  sseClients.clear()
  server.close(() => process.exit(0))
}

process.on('SIGINT', close)
process.on('SIGTERM', close)
