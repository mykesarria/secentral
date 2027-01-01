#!/usr/bin/env node

import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import net from 'node:net'
import http from 'node:http'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..')
const appRoot = path.join(root, 'cmd/manager/web/app')
const managerWebRoot = path.dirname(appRoot)
const requireBrowser = process.argv.includes('--require-browser')
const keepArtifacts = process.argv.includes('--keep-artifacts')
const prepareFixtureOnly = process.argv.includes('--prepare-fixture-only')

function log(message) {
  process.stdout.write(`${message}\n`)
}

function findBrowser() {
  const candidates = [
    process.env.CHROMIUM_BIN,
    'chromium',
    'chromium-browser',
    'google-chrome',
    'google-chrome-stable',
  ].filter(Boolean)
  for (const candidate of candidates) {
    if (candidate.includes('/') && spawnSync('test', ['-x', candidate]).status === 0) {
      return candidate
    }
    const result = spawnSync('sh', ['-c', `command -v ${JSON.stringify(candidate)}`], {
      encoding: 'utf8',
    })
    if (result.status === 0 && result.stdout.trim()) return result.stdout.trim()
  }
  return ''
}

async function freePort() {
  return await new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      const port = typeof address === 'object' && address ? address.port : 0
      server.close((error) => error ? reject(error) : resolve(port))
    })
  })
}

function fixtureScript() {
  return String.raw`(() => {
    const now = () => Date.now()
    const requestLog = []
    const metricSources = new Set()

    function metricsPayload() {
      return {
        cpu_percent: 12.5, cpu_cores: state.cpuCores, cpu_temp: state.cpuTemp,
        cpu_temp_available: state.cpuTempAvailable, cpu_temp_source: state.cpuTempSource,
        load_avg: [0.35, 0.42, 0.55],
        mem_used_mb: 1024, mem_total_mb: 4096, mem_percent: 25,
        disk_used_gb: 12, disk_total_gb: 64, disk_percent: 18.75,
        disk_read_mbps: 0.4, disk_write_mbps: 0.2, uptime_s: 3600,
        interfaces: [{ name: 'eth0', role: state.mode === 'gateway' ? 'wan' : 'host', ipv4: '192.0.2.10', ipv6: [], mac: '02:00:00:00:00:10', up: true, rx_bytes: 1024, tx_bytes: 2048, rx_drops: 2, tx_drops: 1, rx_pps: 2, tx_pps: 3, rx_mbps: 0.2, tx_mbps: 0.1, peak_rx_mbps_1h: 0.8, speed_mbps: 1000 }],
        conntrack: { total: 42, max: 262144, tcp: 30, udp: 12 },
        services: {}, mode: state.mode, gateway: '192.0.2.1', gateway_ipv6: '', wan_probe_ready: true, wan_rtt_ms: 1.7, wan_loss_pct: 0, active_sockets: 57, lan_clients: 3, lan_lan_mbps: 0.05, dns: '127.0.0.1',
        hostname: 'secentral-test', os_name: 'Debian GNU/Linux 13', kernel_version: '6.12-test',
        process_health: [
          { name: 'secentral-manager', pid: 100, active: true, cpu_percent: 1, mem_mb: 20 },
          { name: 'secentral-netdaemon', pid: 101, active: true, cpu_percent: 1, mem_mb: 18 },
          { name: 'nftables', pid: 0, active: true, cpu_percent: 0, mem_mb: 0 },
          { name: 'unbound', pid: 102, active: true, cpu_percent: 0.5, mem_mb: 30 },
          { name: 'suricata', pid: 103, active: true, cpu_percent: 2, mem_mb: 80 },
          { name: 'secentral-dhcp', pid: 104, active: true, cpu_percent: 0.1, mem_mb: 8 },
          { name: 'networking', pid: 0, active: true, cpu_percent: 0, mem_mb: 0 },
        ],
        dns_policy: { available: true, source: 'unbound-rpz', queries_total: state.dnsBlockedTotal + state.dnsAllowedTotal, blocked_total: state.dnsBlockedTotal, allowed_total: state.dnsAllowedTotal, cache_hits: 60, recursive: 36, nxdomain: 20, category_cache: 60, category_recursive: 16, category_blocked: 4, category_nxdomain: 20, hit_rate_pct: 60, blocked_rate: 0.1, allowed_rate: 2.4 },
        timestamp_ms: now(),
      }
    }

    function connectionRows(count = 120) {
      return Array.from({ length: count }, (_, index) => {
        const n = index + 1
        const remote = '192.0.2.' + ((n % 200) + 20)
        const inbound = n % 3 !== 0
        const ssh = inbound && n % 10 === 0
        return {
          id: 'flow-' + n, mode: 'host', direction: inbound ? 'inbound' : 'outbound', protocol: n % 4 === 0 ? 'udp' : 'tcp',
          src: inbound ? remote : '192.0.2.10', dst: inbound ? '192.0.2.10' : remote,
          src_port: inbound ? String(50000 + n) : String(40000 + n), dst_port: inbound ? (ssh ? '22' : '8080') : (n % 4 === 0 ? '53' : '443'),
          client_ip: '192.0.2.10', client_port: inbound ? (ssh ? '22' : '8080') : String(40000 + n),
          remote_ip: remote, remote_port: inbound ? String(50000 + n) : (n % 4 === 0 ? '53' : '443'),
          service_port: inbound ? (ssh ? '22' : '8080') : (n % 4 === 0 ? '53' : '443'),
          remote_host: n === 1 ? 'notebook-financeiro' : 'client-' + String(n).padStart(3, '0'),
          remote_host_source: n === 1 ? 'manual' : 'dhcp', remote_host_confidence: 'high', local_host: 'secentral-test',
          domain: inbound ? '' : 'service-' + n + '.example', dns_source: inbound ? '' : 'dnstap', dns_confidence: inbound ? '' : 'high',
          service: inbound ? (ssh ? 'SSH' : 'TCP/8080') : (n % 4 === 0 ? 'DNS' : 'HTTPS'), state: 'ESTABLISHED', nat: false,
          bytes_up: 1000 + n, bytes_dn: 2000 + n, packets_up: 10 + n, packets_dn: 20 + n,
          process_pid: ssh ? 222 : 111, process_uid: 0, process_name: ssh ? 'sshd' : 'secentral-manager', process_user: ssh ? 'root' : 'secentral',
          first_seen: '2026-08-06T20:00:00Z', last_seen: '2026-08-06T20:05:00Z', observed_at: '2026-08-06T20:05:00Z', ttl: 300, policy_status: 'allowed',
        }
      })
    }

    function lynisRun(id = 1, hardening = 82) {
      const completed = new Date(Date.UTC(2026, 7, 19, 20, id, 0)).toISOString()
      return {
        summary: {
          id, status: 'completed', started_at: completed, completed_at: completed,
          duration_ms: 1250, version: '3.1.4-test', operating_mode: state?.mode || 'host',
          hardening_index: hardening, tests_performed: 245, warning_count: 1,
          suggestion_count: 1, report_bytes: 4096, notice: '',
        },
        findings: [
          { kind: 'warning', test_id: 'SSH-7408', message: 'Revisar configuração SSH', context: 'Auditoria local', solution: 'Aplicar hardening conforme política.' },
          { kind: 'suggestion', test_id: 'KRNL-6000', message: 'Revisar parâmetros de kernel', context: 'Auditoria local', solution: 'Validar parâmetros recomendados.' },
        ],
        report: [
          { key: 'hardening_index', value: String(hardening) },
          { key: 'warning[]', value: 'SSH-7408|Revisar configuração SSH' },
          { key: 'suggestion[]', value: 'KRNL-6000|Revisar parâmetros de kernel' },
        ],
      }
    }

    function chkrootkitRun(id = 1, signals = 1) {
      const completed = new Date(Date.UTC(2026, 7, 20, 10, id, 0)).toISOString()
      return {
        summary: {
          id, status: 'completed', started_at: completed, completed_at: completed,
          duration_ms: 2100, version: '0.58b-test', operating_mode: state?.mode || 'host',
          tests_checked: 84, clean_count: 81, signal_count: signals,
          incomplete_count: 2, output_bytes: 8192, notice: '',
        },
        findings: [
          { kind: 'warning', test: 'Linux/Ebury', message: 'WARNING: indicador de teste para revisão contextual' },
          { kind: 'not_tested', test: 'lkm', message: 'not tested: recurso indisponível no ambiente de teste' },
        ],
      }
    }

    function normalizedSecurityFindings() {
      return [
        { id: 'suricata:900001:1', source: 'suricata', class: 'network_alert', severity: 'high', status: 'blocked', category: 'Test', title: 'ET TEST blocked flow', description: 'TCP tls', resource: '192.0.2.10:51515 → 198.51.100.20:443', recommendation: 'Revisar alerta e fluxo.', observed_at: '2026-08-20T10:04:00Z', scope: 'network', source_ref: 'sid:900001' },
        { id: 'chkrootkit:1:1', source: 'chkrootkit', class: 'compromise_indicator', severity: 'medium', status: 'review_required', category: 'warning', title: 'Linux/Ebury', description: 'WARNING: indicador de teste para revisão contextual', resource: 'Linux/Ebury', recommendation: 'Revisar o sinal no contexto do host.', observed_at: '2026-08-20T10:03:00Z', scope: 'local_host', source_ref: 'run:1#1' },
        { id: 'lynis:1:1', source: 'lynis', class: 'posture', severity: 'medium', status: 'review_required', category: 'warning', title: 'SSH-7408', description: 'Revisar configuração SSH', resource: '/etc/ssh/sshd_config', recommendation: 'Aplicar hardening conforme política.', observed_at: '2026-08-20T10:01:00Z', scope: 'local_host', source_ref: 'run:1#1' },
      ]
    }

    function normalizedSecurityCorrelations() {
      return [
        { id: 'corr:network-test', kind: 'network_activity', severity: 'high', confidence: 'high', status: 'contained', title: 'Alerta Suricata relacionado a fluxo e bloqueio', summary: 'Suricata, conntrack e nftables observaram a mesma entidade em janela compatível.', scope: 'network', first_seen: '2026-08-20T10:03:30Z', last_seen: '2026-08-20T10:04:10Z', entities: [{ type: 'remote_ip', value: '198.51.100.20' }, { type: 'port', value: '443' }, { type: 'process', value: 'curl' }], evidence: [
          { source: 'suricata', type: 'network_alert', observed_at: '2026-08-20T10:04:00Z', title: 'ET TEST blocked flow', resource: '198.51.100.20:443', source_ref: 'sid:900001' },
          { source: 'connections', type: 'connection', observed_at: '2026-08-20T10:03:50Z', title: 'Fluxo observado pelo conntrack', resource: 'curl · TCP/443', source_ref: 'connection:42' },
          { source: 'nftables', type: 'firewall_event', observed_at: '2026-08-20T10:04:10Z', title: 'Bloqueio nftables observado', resource: '198.51.100.20:443', source_ref: 'firewall:77' },
        ], rationale: ['IP remoto, porta e protocolo coincidem.', 'As evidências ocorreram dentro de cinco minutos.'], recommendation: 'Revisar o alerta e o processo associado antes de qualquer resposta adicional.' },
        { id: 'corr:host-test', kind: 'host_risk_context', severity: 'medium', confidence: 'low', status: 'review_required', title: 'Postura e indício local requerem revisão conjunta', summary: 'Lynis e chkrootkit produziram evidências próximas no mesmo appliance; isso não prova causalidade.', scope: 'local_host', first_seen: '2026-08-20T10:01:00Z', last_seen: '2026-08-20T10:03:00Z', entities: [{ type: 'host', value: 'secentral-test' }], evidence: [
          { source: 'lynis', type: 'posture', observed_at: '2026-08-20T10:01:00Z', title: 'SSH-7408', resource: '/etc/ssh/sshd_config', source_ref: 'run:1#1' },
          { source: 'chkrootkit', type: 'compromise_indicator', observed_at: '2026-08-20T10:03:00Z', title: 'Linux/Ebury', resource: 'Linux/Ebury', source_ref: 'run:1#1' },
        ], rationale: ['As duas fontes locais produziram sinais na janela de contexto do host.'], recommendation: 'Investigar as evidências individualmente; a correlação não confirma comprometimento.' },
      ]
    }

    function vpnOverview() {
      return {
        backend: 'wireguard', installed: true, version: 'wireguard-tools v1.0.20210914-test',
        configured: true, enabled: state.vpnEnabled, active: state.vpnActive,
        service_status: state.vpnActive ? 'active' : 'inactive', interface_name: 'secentral-wg0',
        public_key: 'ERERERERERERERERERERERERERERERERERERERERERE=',
        addresses: state.vpnConfig.addresses, listen_port: state.vpnConfig.listen_port,
        mtu: state.vpnConfig.mtu, dns: state.vpnConfig.dns, default_route_guard: true,
        peers: state.vpnConfig.peers.map((peer, index) => ({
          ...peer, connected: state.vpnActive && index === 0,
          latest_handshake: state.vpnActive && index === 0 ? new Date(now() - 45_000).toISOString() : '',
          receive_bytes: state.vpnActive && index === 0 ? 2_400_000 : 0,
          transmit_bytes: state.vpnActive && index === 0 ? 780_000 : 0,
        })),
        routes: state.vpnConfig.peers.flatMap((peer) => peer.allowed_ips),
        receive_errors: 0, transmit_errors: 0,
        observed_at: new Date().toISOString(), issues: [],
      }
    }

    const state = {
      requests: requestLog,
      dnsStatus: 'inactive',
      dnsStartFailure: '',
      dnsActionDelay: 200,
      mode: 'host',
      cpuCores: 4,
      cpuTemp: 48,
      cpuTempAvailable: true,
      cpuTempSource: 'coretemp · Package id 0',
      dnsBlockedTotal: 4,
      dnsAllowedTotal: 96,
      updateWarning: '',
      settingsSaveDelay: 220,
      connections: connectionRows(),
      lynisRuns: [],
      chkrootkitRuns: [],
      tetragonPolicies: { 'observe-sensitive-paths': false, 'observe-privilege-change': false },
      vpnEnabled: true,
      vpnActive: true,
      vpnConfig: {
        backend: 'wireguard', interface_name: 'secentral-wg0', addresses: ['10.44.0.1/24'],
        listen_port: 51820, mtu: 1420, dns: [], enabled: true,
        peers: [{ id: 'branch-1', name: 'Filial Centro', public_key: 'IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=', endpoint: '198.51.100.20:51820', allowed_ips: ['10.80.0.0/24'], persistent_keepalive: 25 }],
      },
      reset() {
        requestLog.length = 0
        this.dnsStatus = 'inactive'
        this.dnsStartFailure = ''
        this.dnsActionDelay = 200
        this.mode = 'host'
        this.cpuCores = 4
        this.cpuTemp = 48
        this.cpuTempAvailable = true
        this.cpuTempSource = 'coretemp · Package id 0'
        this.dnsBlockedTotal = 4
        this.dnsAllowedTotal = 96
        this.updateWarning = ''
        this.settingsSaveDelay = 220
        this.connections = connectionRows()
        this.lynisRuns = [lynisRun(1, 82)]
        this.chkrootkitRuns = [chkrootkitRun(1, 1)]
        this.tetragonPolicies = { 'observe-sensitive-paths': false, 'observe-privilege-change': false }
        this.vpnEnabled = true
        this.vpnActive = true
        this.vpnConfig = { backend: 'wireguard', interface_name: 'secentral-wg0', addresses: ['10.44.0.1/24'], listen_port: 51820, mtu: 1420, dns: [], enabled: true, peers: [{ id: 'branch-1', name: 'Filial Centro', public_key: 'IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=', endpoint: '198.51.100.20:51820', allowed_ips: ['10.80.0.0/24'], persistent_keepalive: 25 }] }
      },
      emitMetrics() {
        for (const source of metricSources) {
          source.onmessage?.({ data: JSON.stringify({ payload: metricsPayload(), ts: now() }) })
        }
      },
    }
    state.lynisRuns = [lynisRun(1, 82)]
    state.chkrootkitRuns = [chkrootkitRun(1, 1)]
    window.__SECENTRAL_TEST__ = state

    function response(value, status = 200, headers = {}) {
      return new Response(typeof value === 'string' ? value : JSON.stringify(value), {
        status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
      })
    }

    async function route(url, options = {}) {
      const parsed = new URL(String(url), 'https://secentral.test')
      const method = String(options.method || 'GET').toUpperCase()
      const body = typeof options.body === 'string' ? options.body : ''
      requestLog.push({ method, path: parsed.pathname, search: parsed.search, body, at: now() })

      if (parsed.pathname === '/api/metrics') return response(metricsPayload())
      if (parsed.pathname === '/api/dashboard/timeline') return response({ from: '2026-08-06T19:00:00Z', to: '2026-08-06T20:00:00Z', bucket_seconds: 60, sample_interval_seconds: 5, security_source: 'unbound-rpz', points: [] })
      if (parsed.pathname === '/api/system/updates' && method === 'GET') return response({ total: 2, security: 1, kernel: '', packages: [], checked_at: '2026-08-06T20:00:00Z', refreshed: false, stale: false, warning: '' })
      if (parsed.pathname === '/api/system/updates/check' && method === 'POST') {
        await new Promise((resolve) => setTimeout(resolve, 900))
        const updatePayload = { total: 3, security: 1, kernel: 'linux-image-test', packages: [{ name: 'curl', version: '1.2.3', arch: 'amd64' }], checked_at: '2026-08-06T20:01:00Z', refreshed: !state.updateWarning, stale: Boolean(state.updateWarning), warning: state.updateWarning }; state.lastUpdateResponse = updatePayload; return response(updatePayload)
      }
      if (parsed.pathname === '/api/ids/alerts') return response({ alerts: [], total: 0 })
      if (parsed.pathname === '/api/ids/overview') return response({
        config: { mode: 'ids', profile: 'balanced', interface: 'eth0', home_networks: ['192.0.2.0/24'], max_pending: 1024, autostart: true },
        runtime: { installed: true, version: '8.0-test', nfq_supported: true, service_status: 'active', config_valid: true, rule_count: 1234, blocking_rule_count: 12, alert_count: 7, blocked_count: 2, alerts_today: 3, alerts: [], operating_mode: state.mode, interfaces: ['eth0'], observed_at: new Date().toISOString() },
        sources: [], warnings: [], runtime_available: true,
      })
      if (parsed.pathname === '/api/firewall/status') return response({ status: 'active', version: '1.0-test', table: 'inet secentral', backend: 'Netlink', mode: state.mode, configured_rules: 8, enabled_rules: 7, disabled_rules: 1, applied_policies: 7, desired_signature: 'same', applied_signature: 'same', synchronized: true, last_applied_at: new Date().toISOString() })
      if (parsed.pathname === '/api/tetragon/overview') return response({ runtime: { installed: true, version: '1.7-test', service_status: 'active', service_enabled: true, socket_available: true, event_log_ready: true, event_log_bytes: 2048, operating_mode: state.mode, observed_at: new Date().toISOString() }, compatibility: [{ id: 'kernel', label: 'Kernel', status: 'pass', detail: 'ok' }], policies: [
        { id: 'observe-sensitive-paths', title: 'Observar caminhos sensíveis', mode: 'observability', enabled: Boolean(state.tetragonPolicies['observe-sensitive-paths']), managed: true, drifted: false, restart_required: false, detail: 'TracingPolicy gerenciada pelo SECENTRAL.' },
        { id: 'observe-privilege-change', title: 'Observar mudanças de privilégio', mode: 'observability', enabled: Boolean(state.tetragonPolicies['observe-privilege-change']), managed: true, drifted: false, restart_required: false, detail: 'TracingPolicy gerenciada pelo SECENTRAL.' },
      ], tetra_available: true, warnings: [] })
      if (parsed.pathname === '/api/tetragon/events') return response({ generated_at: new Date().toISOString(), since_minutes: 60, limit: 200, log_available: true, log_bytes: 2048, events: [{ timestamp: '2026-08-20T10:03:55Z', category: 'process', event_type: 'process_exec', process: '/usr/bin/curl', pid: 4242, uid: 1000, detail: 'exec redigido' }] })
      if (parsed.pathname === '/api/tetragon/probe' && method === 'POST') return response({ config: { available: true, success: true, output: ['kernel ok'] }, runtime: JSON.parse(body || '{}').runtime ? { available: true, success: true, output: ['eBPF ok'] } : undefined, observed_at: new Date().toISOString() })
      if (parsed.pathname.startsWith('/api/tetragon/policies/') && method === 'PUT') { const id = decodeURIComponent(parsed.pathname.split('/').pop()); if (!(id in state.tetragonPolicies)) return response({ error: 'policy not managed' }, 404); const enabled = Boolean(JSON.parse(body || '{}').enabled); state.tetragonPolicies[id] = enabled; return response({ policy: { id, title: id, mode: 'observability', enabled, managed: true, drifted: false, restart_required: false, detail: 'TracingPolicy gerenciada pelo SECENTRAL.' }, restarted: true, observed_at: new Date().toISOString() }) }
      if ((parsed.pathname === '/api/system/services/tetragon/start' || parsed.pathname === '/api/system/services/tetragon/stop' || parsed.pathname === '/api/system/services/tetragon/restart') && method === 'POST') return response({ service: 'tetragon', action: parsed.pathname.split('/').pop() })
      if (parsed.pathname === '/api/security/findings' && method === 'GET') return response({ since: '2026-08-13T10:00:00Z', until: '2026-08-20T10:05:00Z', limit: 200, findings: normalizedSecurityFindings(), truncated: false, generated_at: new Date().toISOString() })
      if (parsed.pathname === '/api/security/correlations' && method === 'GET') return response({ since: '2026-08-13T10:00:00Z', until: '2026-08-20T10:05:00Z', limit: 100, correlations: normalizedSecurityCorrelations(), truncated: false, source_errors: {}, generated_at: new Date().toISOString() })
      if (parsed.pathname === '/api/security/lynis/overview' && method === 'GET') {
        const active = state.lynisRuns.find((run) => run.summary.status === 'running')?.summary
        const latest = state.lynisRuns.find((run) => run.summary.status === 'completed' || run.summary.status === 'failed')?.summary
        return response({ runtime: {
          installed: true, ready: !active, version: '3.1.4-test', timer_status: 'masked', timer_enabled: false, timer_masked: true,
          service_status: 'inactive', service_active: false, schedule_safe: true, scan_running: Boolean(active),
          operating_mode: state.mode, observed_at: new Date().toISOString(),
        }, scan_state: active ? 'running' : (latest?.status || 'idle'), active, latest })
      }
      if (parsed.pathname === '/api/security/lynis/history' && method === 'GET') return response(state.lynisRuns.map((run) => ({ ...run.summary, operating_mode: state.mode })))
      if (parsed.pathname.startsWith('/api/security/lynis/runs/') && method === 'GET') {
        const id = Number(parsed.pathname.split('/').pop())
        const run = state.lynisRuns.find((item) => item.summary.id === id)
        return run ? response({ ...run, summary: { ...run.summary, operating_mode: state.mode } }) : response({ error: 'not found' }, 404)
      }
      if (parsed.pathname === '/api/security/lynis/audit' && method === 'POST') {
        await new Promise((resolve) => setTimeout(resolve, 120))
        const id = Math.max(0, ...state.lynisRuns.map((item) => item.summary.id)) + 1
        const completed = lynisRun(id, 86)
        completed.summary.operating_mode = state.mode
        const running = {
          summary: { ...completed.summary, status: 'running', completed_at: '', duration_ms: 0, hardening_index: -1, tests_performed: 0, warning_count: 0, suggestion_count: 0, report_bytes: 0 },
          findings: [],
          report: [],
        }
        state.lynisRuns.unshift(running)
        window.setTimeout(() => {
          const index = state.lynisRuns.findIndex((item) => item.summary.id === id)
          if (index >= 0) state.lynisRuns[index] = completed
        }, 550)
        return response(running, 202)
      }
      if (parsed.pathname === '/api/security/chkrootkit/overview' && method === 'GET') {
        const active = state.chkrootkitRuns.find((run) => run.summary.status === 'running')?.summary
        const latest = state.chkrootkitRuns.find((run) => run.summary.status === 'completed' || run.summary.status === 'failed')?.summary
        return response({ runtime: {
          installed: true, ready: !active, version: '0.58b-test', timer_status: 'masked', timer_enabled: false, timer_masked: true,
          service_status: 'masked', service_masked: true, service_active: false,
          daily_status: 'disabled', daily_enabled: false, schedule_safe: true, scan_running: Boolean(active),
          operating_mode: state.mode, observed_at: new Date().toISOString(),
        }, scan_state: active ? 'running' : (latest?.status || 'idle'), active, latest })
      }
      if (parsed.pathname === '/api/security/chkrootkit/history' && method === 'GET') return response(state.chkrootkitRuns.map((run) => ({ ...run.summary, operating_mode: state.mode })))
      if (parsed.pathname.startsWith('/api/security/chkrootkit/runs/') && method === 'GET') {
        const id = Number(parsed.pathname.split('/').pop())
        const run = state.chkrootkitRuns.find((item) => item.summary.id === id)
        return run ? response({ ...run, summary: { ...run.summary, operating_mode: state.mode } }) : response({ error: 'not found' }, 404)
      }
      if (parsed.pathname === '/api/security/chkrootkit/scan' && method === 'POST') {
        await new Promise((resolve) => setTimeout(resolve, 120))
        const id = Math.max(0, ...state.chkrootkitRuns.map((item) => item.summary.id)) + 1
        const completed = chkrootkitRun(id, 0)
        completed.summary.operating_mode = state.mode
        const running = {
          summary: { ...completed.summary, status: 'running', completed_at: '', duration_ms: 0, tests_checked: 0, clean_count: 0, signal_count: 0, incomplete_count: 0, output_bytes: 0 },
          findings: [],
        }
        state.chkrootkitRuns.unshift(running)
        window.setTimeout(() => {
          const index = state.chkrootkitRuns.findIndex((item) => item.summary.id === id)
          if (index >= 0) state.chkrootkitRuns[index] = completed
        }, 550)
        return response(running, 202)
      }

      if (parsed.pathname === '/api/connections' || parsed.pathname === '/api/connections/history') return response({ mode: state.mode, host_interface: 'eth0', wan_interface: state.mode === 'gateway' ? 'eth0' : '', lan_interface: state.mode === 'gateway' ? 'eth1' : '', lan_prefixes: state.mode === 'gateway' ? ['192.168.50.0/24'] : [], classification_ready: true, generated_at: new Date().toISOString(), accounting_enabled: true, connections: state.connections, firewall_events: { running: true, dropped: 0, events: [] } })
      if (parsed.pathname === '/api/connections/timeline') return response({ from: '', to: '', bucket_seconds: 60, points: [] })

      if (parsed.pathname === '/api/dns/status') return response({ status: state.dnsStatus, active: state.dnsStatus === 'active' })
      if (parsed.pathname === '/api/dns/stats') return response({ available: state.dnsStatus === 'active', total: 100, cache_hits: 80, cache_misses: 20, blocked: 4, allowed: 96, policy_domains: 500 })
      if (parsed.pathname === '/api/dns/events') return response({ available: state.dnsStatus === 'active', events: [] })
      if (parsed.pathname === '/api/dns/upstream' && method === 'GET') return response({ dns_upstream_profile: 'quad9-cf', dns_upstream_custom: '' })
      if (parsed.pathname === '/api/dns/upstream' && method === 'POST') return response({ ok: true })
      if (parsed.pathname === '/api/dns/overrides' && method === 'GET') return response({ overrides: [] })
      if (parsed.pathname === '/api/blocklists' && method === 'GET') return response({ blocklists: [] })
      if (parsed.pathname === '/api/blocklists/update' && method === 'POST') return response({ summary: { warnings: [], cached_results: {} } })
      if (parsed.pathname === '/api/system/services/unbound/start' && method === 'POST') {
        await new Promise((resolve) => setTimeout(resolve, state.dnsActionDelay))
        if (state.dnsStartFailure) return response({ error: state.dnsStartFailure }, 502)
        state.dnsStatus = 'active'
        return response({ service: 'unbound', unit: 'unbound.service', action: 'start' })
      }
      if (parsed.pathname === '/api/system/services/unbound/stop' && method === 'POST') {
        state.dnsStatus = 'inactive'
        return response({ service: 'unbound', unit: 'unbound.service', action: 'stop' })
      }

      if (parsed.pathname === '/api/settings/general' && method === 'GET') return response({ mode: state.mode, hostname: 'secentral-test', domain: 'local', language: 'pt-BR', timezone: 'America/Porto_Velho', retentionDays: 90, networkReady: true, networkSynchronized: true, networkWarning: '' })
      if (parsed.pathname === '/api/settings/general' && method === 'PUT') { await new Promise((resolve) => setTimeout(resolve, state.settingsSaveDelay)); const next = JSON.parse(body || '{}'); if (next.mode === 'host' || next.mode === 'gateway') state.mode = next.mode; return response({ ...next, mode: state.mode, applied: ['general'], restartRequired: false, networkReady: true, networkSynchronized: true, networkWarning: '' }) }
      if (parsed.pathname === '/api/settings/system') return response({ hostname: 'secentral-test', osName: 'Debian GNU/Linux 13', kernelVersion: '6.12-test', arch: 'amd64', uptime: '1h', cpuModel: 'Test CPU', goVersion: 'go1.26.0', version: '0.1.0-r12.5-test', buildTime: '2026-08-06T20:00:00Z', commit: 'test' })
      if (parsed.pathname === '/api/settings/components') return response({ components: [] })
      if (parsed.pathname === '/api/settings/kernel') return response({ params: [] })
      if (parsed.pathname === '/api/settings/users') return response({ users: [] })
      if (parsed.pathname === '/api/settings/session') return response({ username: 'admin', role: 'admin', ip: '127.0.0.1', browser: 'Chromium', expiresIn: '15m', loginTime: 'agora', mustChangePassword: false })
      if (parsed.pathname === '/api/network/overview' && method === 'GET') return response({
        mode: state.mode, observed_at: new Date().toISOString(), interfaces: [], interface_profiles: {},
        kernel_routes: [], managed_routes: [], managed_gateways: [], gateway_status: [],
        configured_vlans: [], configured_links: [], devices: [], device_stats: {},
        dhcp: { service_status: 'inactive', config: { enabled: false, dns: [], reservations: [], scopes: [] } },
      })
      if (parsed.pathname === '/api/vpn/overview' && method === 'GET') return response(vpnOverview())
      if (parsed.pathname === '/api/vpn/config' && method === 'PUT') {
        state.vpnConfig = JSON.parse(body || '{}')
        state.vpnEnabled = Boolean(state.vpnConfig.enabled)
        state.vpnActive = state.vpnEnabled
        return response(vpnOverview())
      }
      if (parsed.pathname.startsWith('/api/vpn/control/') && method === 'POST') {
        const action = parsed.pathname.split('/').pop()
        if (action === 'enable') { state.vpnEnabled = true; state.vpnActive = true }
        if (action === 'disable') { state.vpnEnabled = false; state.vpnActive = false }
        if (action === 'start' || action === 'restart') state.vpnActive = true
        if (action === 'stop') state.vpnActive = false
        return response(vpnOverview())
      }
      if (parsed.pathname === '/api/settings/backup') return response({ lastBackup: null, lastRestore: null, backupSize: null })
      if (parsed.pathname === '/api/system/services' && method === 'GET') return response({ services: [
        { id: 'manager', name: 'Manager', description: 'API', unit: 'secentral-manager.service', status: 'active', pid: 100, cpu: '1%', memory: '20 MB', uptime: '1h', canRestart: true, canStop: false },
        { id: 'unbound', name: 'Unbound', description: 'DNS', unit: 'unbound.service', status: state.dnsStatus, pid: state.dnsStatus === 'active' ? 102 : 0, cpu: '0%', memory: '0 MB', uptime: '', canRestart: true, canStop: true },
      ] })
      if (parsed.pathname === '/api/audit/overview' && method === 'GET') {
        const auditEvents = [
          ...Array.from({ length: 6 }, (_, index) => ({ id: 'journal-error-' + (index + 1), timestamp: new Date(now() - (index + 1) * 4000).toISOString(), source: 'journal', level: 'error', service: index % 2 ? 'manager' : 'suricata', unit: index % 2 ? 'secentral-manager.service' : 'suricata.service', category: 'service', pid: 103 + index, message: 'Falha operacional de teste ' + (index + 1) })),
          ...Array.from({ length: 6 }, (_, index) => ({ id: 'journal-warning-' + (index + 1), timestamp: new Date(now() - (index + 1) * 4500 - 1000).toISOString(), source: 'journal', level: 'warning', service: index % 2 ? 'manager' : 'unbound', unit: index % 2 ? 'secentral-manager.service' : 'unbound.service', category: 'service', pid: 120 + index, message: 'Aviso operacional de teste ' + (index + 1) })),
          { id: 'panel-1', timestamp: new Date(now() - 15000).toISOString(), source: 'panel', level: 'info', service: 'manager', category: 'command', action: 'settings.general.update', actor: 'admin', clientIp: '127.0.0.1', message: 'Configurações gerais atualizadas: general', details: { hostname: 'secentral-test' } },
        ]
        const level = parsed.searchParams.get('level') || 'all'
        const visibleAuditEvents = level === 'all'
          ? auditEvents
          : auditEvents.filter((event) => event.level === level)
        return response({
          generatedAt: new Date().toISOString(),
          summary: { totalEvents: visibleAuditEvents.length, errors: visibleAuditEvents.filter((event) => event.level === 'error').length, warnings: visibleAuditEvents.filter((event) => event.level === 'warning').length, panelActions: visibleAuditEvents.filter((event) => event.source === 'panel').length, servicesActive: 2, servicesTotal: 2 },
          sources: { panel: { available: true }, journal: { available: true }, services: { available: true }, integrity: { available: true } },
          integrity: { verified: true, checked: 1 },
          services: [
            { id: 'manager', name: 'SECENTRAL Manager', description: 'API', unit: 'secentral-manager.service', status: 'active', subState: 'running', pid: 100, cpu: '1s', memory: '20 MB', uptime: '1h', canRestart: true, canStop: false },
            { id: 'unbound', name: 'Unbound DNS', description: 'DNS', unit: 'unbound.service', status: 'active', subState: 'running', pid: 102, cpu: '500ms', memory: '30 MB', uptime: '45m', canRestart: true, canStop: true },
          ],
          events: visibleAuditEvents,
        })
      }

      return response({})
    }

    window.fetch = route
    class MockEventSource {
      constructor(url) {
        this.url = url
        this.readyState = 0
        metricSources.add(this)
        setTimeout(() => {
          if (this.closed) return
          this.readyState = 1
          this.onopen?.({ type: 'open' })
          this.onmessage?.({ data: JSON.stringify({ payload: metricsPayload(), ts: now() }) })
        }, 10)
      }
      close() { this.closed = true; this.readyState = 2; metricSources.delete(this) }
    }
    window.EventSource = MockEventSource
  })();`
}

async function prepareFixture() {
  const fixtureRoot = await mkdtemp(path.join(tmpdir(), 'secentral-frontend-'))
  const appDir = path.join(fixtureRoot, 'app')
  await cp(appRoot, appDir, { recursive: true })
  await cp(
    path.join(managerWebRoot, 'secentral-logo.png'),
    path.join(fixtureRoot, 'secentral-logo.png'),
  )
  await cp(
    path.join(managerWebRoot, 'favicon.ico'),
    path.join(fixtureRoot, 'favicon.ico'),
  )
  await writeFile(path.join(appDir, 'behavior-mock.js'), fixtureScript())
  await writeFile(path.join(appDir, 'behavior-health.html'), '<!doctype html><meta charset="utf-8"><title>SECENTRAL_BROWSER_OK</title><body>SECENTRAL_BROWSER_OK</body>')

  const indexPath = path.join(appDir, 'index.html')
  let index = await readFile(indexPath, 'utf8')
  if (!/<script[^>]+type=["']module["'][^>]+src=["']\/app\/assets\/[^"']+\.js(?:\?[^"']*)?["']/.test(index)) {
    throw new Error('frontend module entrypoint not found in fixture index')
  }
  const mockTag = '<script src="/app/behavior-mock.js"></script>'
  if (index.includes('<script type="importmap">')) {
    index = index.replace('<script type="importmap">', `${mockTag}\n  <script type="importmap">`)
  } else {
    index = index.replace(
      /(<script[^>]+type=["']module["'][^>]+src=["']\/app\/assets\/[^"']+\.js(?:\?[^"']*)?["'][^>]*><\/script>)/u,
      `${mockTag}\n  $1`,
    )
  }
  if (!index.includes(mockTag)) throw new Error('unable to inject the behavior fixture before the Vue entrypoint')
  await writeFile(indexPath, index)
  return { fixtureRoot, appDir, indexPath }
}

async function startFixtureServer(fixtureRoot) {
  const contentTypes = new Map([
    ['.html', 'text/html; charset=utf-8'],
    ['.js', 'text/javascript; charset=utf-8'],
    ['.mjs', 'text/javascript; charset=utf-8'],
    ['.css', 'text/css; charset=utf-8'],
    ['.json', 'application/json; charset=utf-8'],
    ['.svg', 'image/svg+xml'],
    ['.png', 'image/png'],
    ['.ico', 'image/x-icon'],
    ['.woff', 'font/woff'],
    ['.woff2', 'font/woff2'],
  ])
  const server = http.createServer(async (request, response) => {
    try {
      const requested = new URL(request.url || '/', 'http://127.0.0.1').pathname
      const decoded = decodeURIComponent(requested)
      const relative = decoded.replace(/^\/+/, '') || 'app/index.html'
      let filePath = path.resolve(fixtureRoot, relative)
      const rootPrefix = `${path.resolve(fixtureRoot)}${path.sep}`
      if (filePath !== path.resolve(fixtureRoot) && !filePath.startsWith(rootPrefix)) {
        response.writeHead(403).end('forbidden')
        return
      }
      if (decoded.endsWith('/')) filePath = path.join(filePath, 'index.html')
      const data = await readFile(filePath)
      response.writeHead(200, {
        'Content-Type': contentTypes.get(path.extname(filePath).toLowerCase()) || 'application/octet-stream',
        'Cache-Control': 'no-store',
      })
      response.end(data)
    } catch {
      response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end('not found')
    }
  })
  const port = await freePort()
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', resolve)
  })
  return {
    origin: `http://127.0.0.1:${port}`,
    close: async () => await new Promise((resolve) => server.close(() => resolve())),
  }
}

class CDPClient {
  constructor(url) {
    this.url = url
    this.nextId = 1
    this.pending = new Map()
    this.listeners = new Map()
    this.socket = null
  }
  async connect() {
    await new Promise((resolve, reject) => {
      const socket = new WebSocket(this.url)
      this.socket = socket
      socket.onopen = resolve
      socket.onerror = reject
      socket.onmessage = (event) => {
        const message = JSON.parse(event.data)
        if (message.id) {
          const pending = this.pending.get(message.id)
          if (!pending) return
          this.pending.delete(message.id)
          if (message.error) pending.reject(new Error(message.error.message))
          else pending.resolve(message.result)
          return
        }
        for (const callback of this.listeners.get(message.method) || []) callback(message.params || {})
      }
      socket.onclose = () => {
        for (const pending of this.pending.values()) pending.reject(new Error('CDP connection closed'))
        this.pending.clear()
      }
    })
  }
  send(method, params = {}) {
    const id = this.nextId++
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject })
      this.socket.send(JSON.stringify({ id, method, params }))
    })
  }
  on(method, callback) {
    const callbacks = this.listeners.get(method) || []
    callbacks.push(callback)
    this.listeners.set(method, callbacks)
    return () => this.listeners.set(method, (this.listeners.get(method) || []).filter((item) => item !== callback))
  }
  once(method, timeout = 10_000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { remove(); reject(new Error(`timeout waiting for ${method}`)) }, timeout)
      const remove = this.on(method, (params) => { clearTimeout(timer); remove(); resolve(params) })
    })
  }
  async evaluate(expression) {
    const result = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true })
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text || 'browser evaluation failed')
    return result.result?.value
  }
  close() { this.socket?.close() }
}

async function waitForJSON(url, timeout = 10_000) {
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url)
      if (response.ok) return await response.json()
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  throw new Error(`timeout waiting for ${url}`)
}


async function waitForPageTarget(url, timeout = 15_000) {
  const deadline = Date.now() + timeout
  let last = []
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url)
      if (response.ok) {
        last = await response.json()
        const target = last.find((item) => item.type === 'page' && item.webSocketDebuggerUrl)
        if (target) return target
      }
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  throw new Error(`timeout waiting for Chromium page target; last=${JSON.stringify(last)}`)
}

async function launchBrowser(browserPath) {
  const debugPort = await freePort()
  const profileDir = await mkdtemp(path.join(tmpdir(), 'secentral-browser-'))
  const browser = spawn(browserPath, [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--allow-file-access-from-files', '--disable-web-security', '--no-first-run', '--no-default-browser-check',
    `--remote-debugging-port=${debugPort}`, `--user-data-dir=${profileDir}`, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] })
  let stderr = ''
  browser.stderr.on('data', (chunk) => { stderr += chunk.toString() })
  let target
  try {
    await waitForJSON(`http://127.0.0.1:${debugPort}/json/version`)
    target = await waitForPageTarget(`http://127.0.0.1:${debugPort}/json/list`)
  } catch (error) {
    browser.kill('SIGKILL')
    await rm(profileDir, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 })
    throw new Error(`${error.message}; chromium stderr=${stderr}`)
  }
  const cdp = new CDPClient(target.webSocketDebuggerUrl)
  await cdp.connect()
  await Promise.all([cdp.send('Page.enable'), cdp.send('Runtime.enable'), cdp.send('Network.enable')])
  // Grid assertions below exercise the desktop layout, not Chromium's narrow
  // default headless viewport (which correctly stacks the cards on mobile).
  await cdp.send('Emulation.setDeviceMetricsOverride', {
    width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false,
  })
  return {
    cdp,
    async close() {
      cdp.close()
      browser.kill('SIGTERM')
      await new Promise((resolve) => {
        const timer = setTimeout(() => { browser.kill('SIGKILL'); resolve() }, 1500)
        browser.once('exit', () => { clearTimeout(timer); resolve() })
      })
      if (!keepArtifacts) await rm(profileDir, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 })
    },
  }
}

async function main() {
  if (prepareFixtureOnly) {
    const fixture = await prepareFixture()
    log(`Behavior fixture kept at ${fixture.fixtureRoot}`)
    return
  }

  const browserPath = findBrowser()
  if (!browserPath) {
    const message = 'Chromium/Chrome not found; browser behavior tests were not executed. Set CHROMIUM_BIN or install Chromium.'
    if (requireBrowser) throw new Error(message)
    log(`[SKIP] ${message}`)
    return
  }

  const fixture = await prepareFixture()
  const fixtureServer = await startFixtureServer(fixture.fixtureRoot)
  const browser = await launchBrowser(browserPath)
  const { cdp } = browser
  const runtimeErrors = []
  const assetFailures = []
  const requestURLs = new Map()
  cdp.on('Runtime.exceptionThrown', ({ exceptionDetails }) => runtimeErrors.push(exceptionDetails.exception?.description || exceptionDetails.text || 'runtime exception'))
  cdp.on('Network.requestWillBeSent', ({ requestId, request }) => requestURLs.set(requestId, request.url))
  cdp.on('Network.loadingFailed', ({ type, errorText, canceled, requestId }) => {
    if (!canceled && ['Script', 'Stylesheet', 'Document'].includes(type)) assetFailures.push(`${type}: ${errorText} ${requestURLs.get(requestId) || requestId}`)
  })

  // Some managed Chromium installations are present on PATH but policy-block
  // every local/file navigation. Treat that as an unavailable browser for the
  // optional target, and as an actionable failure for the required target.
  {
    const loaded = cdp.once('Page.loadEventFired', 7_000)
    await cdp.send('Page.navigate', { url: `${fixtureServer.origin}/app/behavior-health.html` })
    await loaded
    const probe = await cdp.evaluate(`({ href: location.href, title: document.title, body: document.body?.innerText || '' })`)
    const usable = probe?.title === 'SECENTRAL_BROWSER_OK' && probe?.body?.includes('SECENTRAL_BROWSER_OK')
    if (!usable) {
      const message = `Chromium/Chrome is installed but local test navigation is blocked by browser policy; probe=${JSON.stringify(probe)}`
      await browser.close()
      await fixtureServer.close()
      if (!keepArtifacts) await rm(fixture.fixtureRoot, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 })
      if (requireBrowser) throw new Error(message)
      log(`[SKIP] ${message}`)
      return
    }
    runtimeErrors.length = 0
    assetFailures.length = 0
  }

  const evaluate = (expression) => cdp.evaluate(expression)
  async function waitFor(expression, timeout = 10_000, message = expression) {
    const deadline = Date.now() + timeout
    let last
    while (Date.now() < deadline) {
      try { last = await evaluate(expression); if (last) return last } catch (error) { last = error.message }
      await new Promise((resolve) => setTimeout(resolve, 60))
    }
    throw new Error(`timeout waiting for ${message}; last=${JSON.stringify(last)}`)
  }
  let navigationCounter = 0
  async function navigate(page, selector) {
    runtimeErrors.length = 0
    assetFailures.length = 0
    const loaded = cdp.once('Page.loadEventFired', 15_000)
    const url = `${fixtureServer.origin}/app/index.html?behavior=${++navigationCounter}#/${page}`
    await cdp.send('Page.navigate', { url })
    await loaded
    try {
      await waitFor(`Boolean(document.querySelector(${JSON.stringify(selector)}))`, 15_000, selector)
    } catch (error) {
      const diagnostic = await evaluate(`({ href: location.href, title: document.title, main: document.querySelector('.main')?.innerHTML?.slice(0, 8000) || '', bodyText: document.body?.innerText?.slice(-3000) || '' })`)
      throw new Error(`${error.message}; diagnostic=${JSON.stringify(diagnostic)}; runtime=${JSON.stringify(runtimeErrors)}; assets=${JSON.stringify(assetFailures)}`)
    }
    await new Promise((resolve) => setTimeout(resolve, 250))
  }
  async function click(selector) {
    const value = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return 'missing'; if (el.disabled) return 'disabled'; el.click(); return 'clicked'; })()`)
    assert.equal(value, 'clicked', `unable to click ${selector}: ${value}`)
  }
  async function moveMouse(x, y) {
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y })
  }
  async function setValue(selector, value) {
    const result = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set; setter.call(el, ${JSON.stringify(value)}); el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`)
    assert.equal(result, true, `input not found: ${selector}`)
  }
  async function reset() { await evaluate(`window.__SECENTRAL_TEST__.reset()`) }
  async function requestCount(pathname, method = '') {
    return await evaluate(`window.__SECENTRAL_TEST__.requests.filter((item) => item.path === ${JSON.stringify(pathname)} && (!${JSON.stringify(method)} || item.method === ${JSON.stringify(method)})).length`)
  }

  const tests = []
  const test = (name, fn) => tests.push({ name, fn })

  test('Dashboard carrega módulos dinâmicos e trata atualização stale', async () => {
    await navigate('dashboard', '#page-dashboard')
    await reset()
    assert.equal(await evaluate(`document.querySelector('#page-title')?.textContent?.trim()`), 'Dashboard')
    assert.deepEqual(runtimeErrors, [])
    assert.deepEqual(assetFailures, [])
    assert.ok((await evaluate(`document.querySelector('.dashboard-load-card')?.textContent || ''`)).includes('0.55'))
    assert.deepEqual(
      await evaluate(`Array.from(document.querySelectorAll('.dashboard-chart-legend-load .dashboard-legend-item')).map((item) => item.textContent.replace(/\\s+/g, ' ').trim())`),
      ['1 min', '5 min', '15 min'],
    )
    assert.equal(await evaluate(`document.querySelector('#loadChart')?.getAttribute('aria-label')`), 'Carga da CPU em 1, 5 e 15 minutos')
    await waitFor(`Boolean(window.Chart?.getChart(document.querySelector('#loadChart')))`, 5000, 'instância do gráfico de carga')
    assert.equal(
      await evaluate(`window.Chart.getChart(document.querySelector('#loadChart')).scales.y.max < 2`),
      true,
      'o eixo de carga deve se adaptar aos valores observados',
    )
    assert.equal(await evaluate(`document.querySelector('.dashboard-dns-donut-card .card-title')?.textContent?.trim()`), 'Estatísticas do DNS')
    assert.deepEqual(
      await evaluate(`Array.from(document.querySelectorAll('.dashboard-dns-donut-legend .dns-legend-val')).map((item) => item.textContent.trim())`),
      ['60', '16', '4', '20'],
    )
    assert.deepEqual(
      await evaluate(`Array.from(document.querySelectorAll('.dashboard-dns-donut-legend .nav-dot')).map((dot) => getComputedStyle(dot).backgroundColor)`),
      ['rgb(34, 197, 94)', 'rgb(59, 130, 246)', 'rgb(239, 68, 68)', 'rgb(245, 158, 11)'],
    )
    await click('.dashboard-dns-donut-legend .dns-legend-row')
    assert.equal(await evaluate(`window.Chart.getChart(document.querySelector('#dnsDonutChart')).getDataVisibility(0)`), false)
    assert.equal(await evaluate(`document.querySelector('.dashboard-dns-donut-legend .dns-legend-row')?.getAttribute('aria-pressed')`), 'false')
    assert.equal(await evaluate(`document.querySelector('.dashboard-services-card').getBoundingClientRect().width > document.querySelector('.dashboard-conntrack-card').getBoundingClientRect().width`), true)
    assert.equal(await evaluate(`Math.abs(document.querySelector('.dashboard-traffic-card').getBoundingClientRect().bottom - document.querySelector('.dashboard-traffic-card > .dashboard-chart-legend').getBoundingClientRect().bottom) < 2`), true)
    assert.equal(
      await evaluate(`getComputedStyle(document.querySelector('.dashboard-traffic-card > .dashboard-chart-legend')).flexDirection`),
      'row',
      'a legenda do Tráfego deve permanecer horizontal',
    )
    assert.equal(
      await evaluate(`(() => { const items = Array.from(document.querySelectorAll('.dashboard-traffic-card > .dashboard-chart-legend > .dashboard-legend-item')); if (items.length < 2) return false; const first = items[0].getBoundingClientRect(); return items.slice(1).every((item) => Math.abs(item.getBoundingClientRect().top - first.top) < 2) })()`),
      true,
      'os itens da legenda do Tráfego devem permanecer na mesma linha',
    )
    assert.equal(
      await evaluate(`(() => { const canvas = document.querySelector('#trafficChart'); const chart = window.Chart.getChart(canvas); const canvasRect = canvas.getBoundingClientRect(); const legendRect = document.querySelector('.dashboard-traffic-card > .dashboard-chart-legend').getBoundingClientRect(); return (legendRect.top - (canvasRect.top + chart.chartArea.bottom)) <= 20 })()`),
      true,
      'o gráfico de Tráfego não deve reservar espaço vertical excessivo antes da legenda',
    )
    assert.equal(
      await evaluate(`(() => { const body = document.querySelector('.dashboard-traffic-card > .dashboard-chart-body').getBoundingClientRect(); const canvas = document.querySelector('#trafficChart').getBoundingClientRect(); return Math.abs(body.height - canvas.height) <= 2 })()`),
      true,
      'o canvas do Tráfego deve preencher a altura final do corpo do card',
    )
    assert.equal(
      await evaluate(`(() => { const body = document.querySelector('.dashboard-traffic-card > .dashboard-chart-body').getBoundingClientRect(); const chart = window.Chart.getChart(document.querySelector('#trafficChart')); return Math.abs(body.height - chart.height) <= 2 })()`),
      true,
      'o backing store do Chart.js deve acompanhar a altura final do corpo do card',
    )
    // The live chart plots how many queries happened between two samples, taken
    // from the cumulative counters.
    await evaluate(`window.__SECENTRAL_TEST__.dnsAllowedTotal += 6; window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`window.Chart.getChart(document.querySelector('#blockChart')).data.datasets[1].data.some((point) => point.y === 6)`, 3000, 'pico de seis consultas no gráfico')
    await waitFor(`window.Chart.getChart(document.querySelector('#blockChart')).scales.y.max > 6`, 3000, 'eixo DNS acompanha o pico')
    assert.equal(
      await evaluate(`(() => { const chart = window.Chart.getChart(document.querySelector('#blockChart')); return chart.scales.y.max >= 8 && chart.scales.y.ticks.every((tick) => Number.isInteger(tick.value)) })()`),
      true,
      'o eixo DNS deve manter headroom inteiro acima de um pico de seis consultas',
    )
    await evaluate(`window.__SECENTRAL_TEST__.dnsBlockedTotal += 128; window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`window.Chart.getChart(document.querySelector('#blockChart')).data.datasets[0].data.some((point) => point.y === 128)`, 3000, 'pico DNS recebido no gráfico')
    await evaluate(`window.__SECENTRAL_TEST__.emitMetrics()`)
    await new Promise((resolve) => setTimeout(resolve, 1800))
    assert.equal(
      await evaluate(`window.Chart.getChart(document.querySelector('#blockChart')).data.datasets.every((dataset) => dataset.data.at(-1)?.y === 0)`),
      true,
      'as contagens DNS devem encerrar em zero sem cauda exponencial dependente do pico',
    )
    await new Promise((resolve) => setTimeout(resolve, 700))
    const metricCardCenters = await evaluate(`Array.from(document.querySelectorAll('.metric-grid > .mcard')).map((card) => { const rect = card.getBoundingClientRect(); return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 } })`)
    const metricRestPoint = await evaluate(`(() => { const rect = document.querySelector('.dashboard-chart-controls').getBoundingClientRect(); return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 } })()`)
    assert.equal(metricCardCenters.length, 4)
    for (let index = 0; index < metricCardCenters.length; index += 1) {
      await moveMouse(metricCardCenters[index].x, metricCardCenters[index].y)
      await new Promise((resolve) => setTimeout(resolve, 450))
      assert.notEqual(await evaluate(`getComputedStyle(document.querySelectorAll('.metric-grid > .mcard')[${index}]).transform`), 'none')
      await moveMouse(metricRestPoint.x, metricRestPoint.y)
      await new Promise((resolve) => setTimeout(resolve, 750))
      assert.equal(await evaluate(`getComputedStyle(document.querySelectorAll('.metric-grid > .mcard')[${index}]).transform`), 'none')
    }
    await waitFor(`(document.querySelector('.metric-grid')?.textContent || '').includes('57')`, 5000, 'sockets reais no card de topo')
    assert.ok((await evaluate(`document.querySelector('.metric-grid')?.textContent || ''`)).includes('57'))
    await waitFor(`document.querySelector('.dashboard-logs-pagination .num')?.textContent?.trim() === '1 / 3'`, 5000, 'paginação dos logs do Dashboard')
    const firstLogPage = await evaluate(`document.querySelector('.dashboard-log-row strong')?.textContent || ''`)
    await click('button[aria-label="Próxima página dos logs"]')
    await waitFor(`document.querySelector('.dashboard-logs-pagination .num')?.textContent?.trim() === '2 / 3'`, 2000, 'segunda página dos logs')
    assert.notEqual(await evaluate(`document.querySelector('.dashboard-log-row strong')?.textContent || ''`), firstLogPage)
    await evaluate(`window.__SECENTRAL_TEST__.updateWarning = 'Índices locais utilizados; resultado pode estar desatualizado.'`)
    await click('#btn-check-updates')
    await waitFor(`document.querySelector('#btn-check-updates')?.disabled === true`, 2000, 'botão de atualizações ocupado')
    await new Promise((resolve) => setTimeout(resolve, 1200))
    const updateDebug = await evaluate(`({ requests: window.__SECENTRAL_TEST__.requests, text: document.querySelector('.dashboard-updates-error')?.innerText, button: document.querySelector('#btn-check-updates')?.outerHTML, updateWarning: window.__SECENTRAL_TEST__.updateWarning, lastUpdateResponse: window.__SECENTRAL_TEST__.lastUpdateResponse })`)
    assert.ok(String(updateDebug.text || '').includes('desatualizado'), JSON.stringify(updateDebug))
    assert.equal(await requestCount('/api/system/updates/check', 'POST'), 1)
  })

  test('Dashboard acompanha a temperatura e identifica sensor ausente', async () => {
    await navigate('dashboard', '#page-dashboard')
    await waitFor(`document.querySelector('#gv-temp')?.textContent.trim() === '48°C'`, 5000, 'temperatura inicial')
    await evaluate(`window.__SECENTRAL_TEST__.cpuTemp = 74; window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`document.querySelector('#gv-temp')?.textContent.trim() === '74°C'`, 3000, 'temperatura sob carga')
    assert.ok((await evaluate(`document.querySelector('#gv-temp').title`)).includes('coretemp · Package id 0'))
    await waitFor(`(() => { const bar = document.querySelector('#g-temp'); return Math.abs(bar.getBoundingClientRect().width / bar.parentElement.getBoundingClientRect().width - 0.74) < 0.015 })()`, 3000, 'barra acompanha 74 graus')
    await evaluate(`window.__SECENTRAL_TEST__.cpuTempAvailable = false; window.__SECENTRAL_TEST__.cpuTempSource = ''; window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`document.querySelector('#gv-temp')?.textContent.trim() === 'N/A'`, 3000, 'sensor indisponível sem reter temperatura anterior')
    await waitFor(`document.querySelector('#g-temp').getBoundingClientRect().width < 1`, 3000, 'barra sem valor fictício')
    await evaluate(`window.__SECENTRAL_TEST__.cpuTemp = 36; window.__SECENTRAL_TEST__.cpuTempAvailable = true; window.__SECENTRAL_TEST__.cpuTempSource = 'coretemp · Core 0'; window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`document.querySelector('#gv-temp')?.textContent.trim() === '36°C'`, 3000, 'recuperação do sensor')
    await evaluate(`window.__SECENTRAL_TEST__.cpuTemp = 0; window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`document.querySelector('#gv-temp')?.textContent.trim() === '0°C'`, 3000, 'zero medido distinto de indisponível')
    assert.deepEqual(runtimeErrors, [])
  })

  test('Central de Segurança S7 correlaciona evidências e mantém controles operacionais reais', async () => {
    await navigate('tetragon', '#page-security')
    // Navigation starts a fresh fixture. Resetting it after mount would erase
    // the very overview requests asserted below.
    await evaluate(`window.confirm = () => true`)
    await waitFor(`document.querySelectorAll('[data-security-source]').length === 6`, 10_000, 'seis fontes de segurança')
    await waitFor(`document.querySelector('.security-stats-strip')?.textContent?.includes('6/6')`, 10_000, 'fontes consultadas')
    const labels = await evaluate(`Array.from(document.querySelectorAll('#page-security > .tabs > .tab')).map((el) => ({ text: el.textContent.replace(/\\s+/g, ' ').trim(), disabled: el.disabled }))`)
    assert.equal(labels.length, 6)
    assert.deepEqual(labels.map((item) => item.text), ['Visão geral', 'Achados', 'Correlações', 'Tetragon', 'Lynis', 'chkrootkit'])
    assert.equal(await requestCount('/api/tetragon/overview', 'GET') >= 1, true)
    assert.equal(await requestCount('/api/ids/overview', 'GET') >= 1, true)
    assert.equal(await requestCount('/api/firewall/status', 'GET') >= 1, true)
    assert.equal(await requestCount('/api/dns/status', 'GET') >= 1, true)
    assert.equal(await requestCount('/api/security/lynis/overview', 'GET') >= 1, true)
    assert.equal(await requestCount('/api/security/chkrootkit/overview', 'GET') >= 1, true)

    await click('#page-security > .tabs > .tab:nth-child(2)')
    await waitFor(`Boolean(document.querySelector('[data-security-module="findings"]'))`, 10_000, 'módulo Achados')
    assert.equal(await evaluate(`location.hash`), '#/security')
    await waitFor(`document.querySelector('.security-findings-card')?.textContent?.includes('ET TEST blocked flow')`, 5000, 'achado Suricata normalizado')
    assert.equal(await requestCount('/api/security/findings', 'GET') >= 1, true)
    const findingsText = await evaluate(`document.querySelector('[data-security-module="findings"]')?.textContent || ''`)
    assert.ok(findingsText.includes('sid:900001'))
    assert.ok(findingsText.includes('run:1#1'))
    assert.ok(findingsText.includes('Proveniência'))

    await click('#page-security > .tabs > .tab:nth-child(3)')
    await waitFor(`Boolean(document.querySelector('[data-security-module="correlations"]'))`, 10_000, 'módulo Correlações')
    assert.equal(await evaluate(`location.hash`), '#/security')
    await waitFor(`document.querySelector('.security-correlation-list')?.textContent?.includes('Alerta Suricata relacionado a fluxo e bloqueio')`, 5000, 'correlação de rede')
    const correlationText = await evaluate(`document.querySelector('[data-security-module="correlations"]')?.textContent || ''`)
    assert.ok(correlationText.includes('não prova causalidade'))
    assert.ok(correlationText.includes('sid:900001'))
    assert.ok(correlationText.includes('connection:42'))
    assert.equal(await requestCount('/api/security/correlations', 'GET') >= 1, true)

    await click('#page-security > .tabs > .tab:nth-child(4)')
    await waitFor(`Boolean(document.querySelector('#page-tetragon'))`, 10_000, 'módulo Tetragon')
    assert.equal(await evaluate(`location.hash`), '#/security')
    await waitFor(`document.querySelector('#page-tetragon')?.textContent?.includes('Aplicar modo')`, 5000, 'controle real de modo')
    await click('.tetragon-hero-actions button:nth-of-type(2)')
    await waitFor(`window.__SECENTRAL_TEST__.requests.some((item) => item.path === '/api/system/services/tetragon/restart' && item.method === 'POST')`, 5000, 'reinício Tetragon')
    await click('.tetragon-mode-buttons button:nth-child(2)')
    await click('.tetragon-mode-apply .btn-primary')
    await waitFor(`Boolean(document.querySelector('#tetragon-mode-confirm .ui-confirm-accept'))`, 2000, 'confirmação da alteração de modo')
    await click('#tetragon-mode-confirm .ui-confirm-accept')
    await waitFor(`window.__SECENTRAL_TEST__.requests.some((item) => item.path === '/api/settings/general' && item.method === 'PUT')`, 5000, 'modo operacional persistido')
    await waitFor(`window.__SECENTRAL_TEST__.mode === 'gateway'`, 3000, 'conclusão do salvamento de modo')
    await click('.tetragon-tabs .tab:nth-child(4)')
    await waitFor(`document.querySelectorAll('.tetragon-policy-card').length === 2`, 5000, 'políticas Tetragon funcionais')
    await click('.tetragon-policy-card:first-child .ui-switch')
    await waitFor(`window.__SECENTRAL_TEST__.requests.some((item) => item.path === '/api/tetragon/policies/observe-sensitive-paths' && item.method === 'PUT')`, 5000, 'TracingPolicy real')
    assert.equal(await evaluate(`window.__SECENTRAL_TEST__.tetragonPolicies['observe-sensitive-paths']`), true)

    await click('#page-security > .tabs > .tab:nth-child(5)')
    await waitFor(`Boolean(document.querySelector('[data-security-module="lynis"]'))`, 10_000, 'módulo Lynis')
    await waitFor(`document.querySelector('.lynis-stats')?.textContent?.includes('3.1.4-test')`, 5000, 'status Lynis')
    await click('.lynis-view .btn-primary')
    await waitFor(`window.__SECENTRAL_TEST__.requests.some((item) => item.path === '/api/security/lynis/audit' && item.method === 'POST')`, 5000, 'auditoria Lynis')
    await waitFor(`document.querySelector('.lynis-score strong')?.textContent?.trim() === '86'`, 5000, 'novo resultado Lynis')
    await click('.lynis-tabs .tab:nth-child(4)')
    await waitFor(`Boolean(document.querySelector('.lynis-report-table'))`, 3000, 'relatório normalizado do Lynis')
    assert.ok((await evaluate(`document.querySelector('.lynis-report-table')?.textContent || ''`)).includes('hardening_index'))

    await click('#page-security > .tabs > .tab:nth-child(6)')
    await waitFor(`Boolean(document.querySelector('[data-security-module="chkrootkit"]'))`, 10_000, 'módulo chkrootkit')
    await waitFor(`document.querySelector('.chkrootkit-view .chkrootkit-stats')?.textContent?.includes('0.58b-test')`, 5000, 'status chkrootkit')
    assert.ok((await evaluate(`document.querySelector('.chkrootkit-view')?.textContent`)).includes('isoladamente não confirmam comprometimento'))
    await click('.chkrootkit-view .btn-primary')
    await waitFor(`window.__SECENTRAL_TEST__.requests.some((item) => item.path === '/api/security/chkrootkit/scan' && item.method === 'POST')`, 5000, 'varredura chkrootkit')
    await waitFor(`document.querySelector('.chkrootkit-view')?.textContent?.includes('Varredura em andamento')`, 5000, 'lifecycle running do chkrootkit')
    await waitFor(`window.__SECENTRAL_TEST__.chkrootkitRuns[0]?.summary?.status === 'completed'`, 5000, 'conclusão assíncrona do chkrootkit')
    await click('.chkrootkit-tabs .tab:nth-child(2)')
    await waitFor(`Boolean(document.querySelector('.chkrootkit-detection-summary'))`, 3000, 'subguia Detecções do chkrootkit')
    assert.ok((await evaluate(`document.querySelector('.chkrootkit-detection-summary')?.textContent || ''`)).includes('Detecções normalizadas'))

    await click('#page-security > .tabs > .tab:nth-child(1)')
    await waitFor(`Boolean(document.querySelector('[data-security-overview="live"]'))`, 10_000, 'retorno à visão geral')
    await click('.security-section-actions .btn-ghost:last-child')
    // The mode comes from the metrics stream, which the fixture sends on demand.
    await evaluate(`window.__SECENTRAL_TEST__.emitMetrics()`)
    await waitFor(`document.querySelector('.security-section-actions .pill')?.textContent?.trim() === 'Gateway'`, 5000, 'escopo Gateway')
    assert.ok((await evaluate(`document.querySelector('.security-scope-card')?.textContent`)).includes('Tetragon, Lynis e chkrootkit'))
  })

  test('Navegação desmonta Conexões e encerra polling', async () => {
    await navigate('connections', '#page-connections')
    await reset()
    await evaluate(`location.hash = '#/connections'`)
    await waitFor(`document.querySelectorAll('#conn-body tr').length === 50`, 10_000, '50 linhas')
    await new Promise((resolve) => setTimeout(resolve, 3300))
    assert.ok(await requestCount('/api/connections', 'GET') >= 1)
    await click('.app-nav-button[data-page="dns"]')
    await waitFor(`Boolean(document.querySelector('#page-dns'))`, 10_000, 'tela DNS')
    const afterNavigation = await requestCount('/api/connections', 'GET')
    await new Promise((resolve) => setTimeout(resolve, 3400))
    assert.equal(await requestCount('/api/connections', 'GET'), afterNavigation)
  })

  test('VPN WireGuard mostra runtime, protege segredos e aplica configuração real', async () => {
    await navigate('vpn', '#page-vpn')
    await reset()
    await evaluate(`location.hash = '#/vpn'`)
    await waitFor(`document.querySelector('.vpn-stats')?.textContent?.includes('1/1')`, 5000, 'telemetria WireGuard')
    assert.ok((await evaluate(`document.querySelector('#page-vpn')?.textContent || ''`)).includes('Filial Centro'))
    assert.ok((await evaluate(`document.querySelector('#page-vpn')?.textContent || ''`)).includes('Firewall integrado'))
    assert.equal(await evaluate(`Boolean(document.querySelector('input[name="private_key"], input[name="preshared_key"]'))`), false)
    await evaluate(`window.__SECENTRAL_TEST__.vpnConfig.addresses = null`)
    await click('.vpn-heading-actions .btn-ghost')
    await waitFor(`document.querySelector('.vpn-stats')?.textContent?.includes('sem endereço')`, 5000, 'coleção addresses nula normalizada')
    assert.deepEqual(runtimeErrors, [])
    await reset()
    await click('.vpn-heading-actions .btn-ghost')
    await waitFor(`document.querySelector('.vpn-stats')?.textContent?.includes('10.44.0.1/24')`, 5000, 'estado VPN restaurado')
    await click('.vpn-tabs .tab:nth-child(2)')
    await waitFor(`Boolean(document.querySelector('.vpn-form-grid input'))`, 2000, 'formulário VPN')
    await click('#page-vpn form .vpn-form-actions .btn-primary')
    await waitFor(`window.__SECENTRAL_TEST__.requests.some((item) => item.path === '/api/vpn/config' && item.method === 'PUT')`, 5000, 'salvamento VPN')
    const request = await evaluate(`window.__SECENTRAL_TEST__.requests.find((item) => item.path === '/api/vpn/config' && item.method === 'PUT')`)
    const payload = JSON.parse(request.body)
    assert.equal(payload.interface_name, 'secentral-wg0')
    assert.equal(payload.enabled, true)
    assert.deepEqual(payload.addresses, ['10.44.0.1/24'])
    assert.equal(payload.peers.length, 1)
    assert.equal('private_key' in payload, false)
    assert.equal(payload.peers.some((peer) => 'private_key' in peer || 'preshared_key' in peer), false)
    try {
      await waitFor(`document.querySelector('.vpn-alert.is-success')?.textContent?.includes('Configuração aplicada')`, 5000, 'confirmação VPN')
    } catch (error) {
      const diagnostic = await evaluate(`({ alerts: Array.from(document.querySelectorAll('.vpn-alert')).map((el) => el.textContent), config: window.__SECENTRAL_TEST__.vpnConfig, runtime: { enabled: window.__SECENTRAL_TEST__.vpnEnabled, active: window.__SECENTRAL_TEST__.vpnActive } })`)
      throw new Error(`${error.message}; diagnostic=${JSON.stringify(diagnostic)}; runtimeErrors=${JSON.stringify(runtimeErrors)}`)
    }
  })

  test('Conexões filtra, pagina e exporta hostname/processo', async () => {
    await navigate('connections', '#page-connections')
    await waitFor(`document.querySelectorAll('#conn-body tr').length === 50`, 10_000, 'tabela')
    await waitFor(`document.querySelectorAll('.conn-capture-signal').length === 4`, 3000, 'cobertura da captura')
    assert.ok((await evaluate(`document.querySelector('.conn-capture-panel')?.textContent || ''`)).includes('Kernel / conntrack'))
    assert.ok((await evaluate(`document.querySelector('.conn-capture-panel')?.textContent || ''`)).includes('DNS exato por endpoint'))
    assert.equal(await evaluate(`document.querySelector('.conn-table-page-summary')?.textContent?.replace(/\\s+/g,' ').trim()`), 'Página 1 de 3')
    await click('button[aria-label="Próxima página"]')
    await waitFor(`document.querySelector('.conn-table-page-summary')?.textContent?.includes('Página 2 de 3')`, 3000, 'segunda página')
    await setValue('#conn-search', 'notebook-financeiro')
    await click('.conn-filter-actions-main .btn-primary')
    await waitFor(`document.querySelectorAll('#conn-body tr').length === 1`, 3000, 'filtro hostname')
    assert.ok((await evaluate(`document.querySelector('#conn-body')?.textContent`)).includes('notebook-financeiro'))
    await evaluate(`(() => { window.__download = { name: '', text: '' }; URL.createObjectURL = (blob) => { blob.text().then((text) => window.__download.text = text); return 'blob:test' }; URL.revokeObjectURL = () => {}; HTMLAnchorElement.prototype.click = function() { window.__download.name = this.download }; })()`)
    await evaluate(`Array.from(document.querySelectorAll('button')).find((el) => el.textContent?.includes('Exportar CSV'))?.click()`)
    await waitFor(`window.__download?.text?.includes('RemoteHost')`, 3000, 'CSV')
    const csv = await evaluate(`window.__download.text`)
    assert.ok(csv.includes('ProcessName'))
    assert.ok(csv.includes('notebook-financeiro'))
  })

  test('Iniciar Unbound usa rota canônica e bloqueia clique duplo', async () => {
    await navigate('dns', '#page-dns')
    await reset()
    await evaluate(`window.__SECENTRAL_TEST__.dnsActionDelay = 350; location.hash = '#/dns'`)
    await waitFor(`Boolean(document.querySelector('#dns-btn-start'))`, 5000, 'botão iniciar')
    await click('#dns-btn-start')
    await waitFor(`document.querySelector('#dns-btn-start')?.disabled === true && document.querySelector('#dns-btn-start')?.textContent?.includes('Iniciando')`, 2000, 'ocupado')
    await evaluate(`document.querySelector('#dns-btn-start')?.click()`)
    await waitFor(`document.querySelector('.dns-toast')?.textContent?.includes('iniciado com sucesso')`, 5000, 'sucesso')
    assert.equal(await requestCount('/api/system/services/unbound/start', 'POST'), 1)
  })

  test('Erro do Unbound preserva detalhe e restaura botão', async () => {
    await navigate('dns', '#page-dns')
    await reset()
    await evaluate(`window.__SECENTRAL_TEST__.dnsStartFailure = 'verify system resolver path: probe did not reach Unbound'; location.hash = '#/dns'`)
    await waitFor(`Boolean(document.querySelector('#dns-btn-start'))`, 5000, 'botão iniciar')
    await click('#dns-btn-start')
    await waitFor(`document.querySelector('.dns-toast')?.textContent?.includes('probe did not reach Unbound')`, 5000, 'erro detalhado')
    assert.equal(await evaluate(`document.querySelector('#dns-btn-start')?.disabled`), false)
  })

  test('Config salva hostname com rota, método e payload corretos', async () => {
    await navigate('system', '#page-system')
    await reset()
    await evaluate(`location.hash = '#/system'`)
    await waitFor(`document.querySelector('#sys-hostname')?.disabled === false`, 10_000, 'Config carregada')
    await setValue('#sys-hostname', 'secentral-gateway-de-demonstracao-01')
    await click('#page-system .cfg-tab-pane button.btn-primary')
    await waitFor(`document.querySelector('#page-system .toast')?.textContent?.includes('salvas com sucesso')`, 5000, 'confirmação')
    const request = await evaluate(`window.__SECENTRAL_TEST__.requests.find((item) => item.path === '/api/settings/general' && item.method === 'PUT')`)
    assert.ok(request)
    const payload = JSON.parse(request.body)
    assert.equal(payload.hostname, 'secentral-gateway-de-demonstracao-01')
    assert.equal(payload.mode, 'host')
  })

  test('Config bloqueia clique duplo durante o salvamento', async () => {
    await navigate('system', '#page-system')
    await reset()
    await waitFor(`document.querySelector('#sys-hostname')?.disabled === false`, 10_000, 'Config carregada')
    await setValue('#sys-hostname', 'secentral-sem-duplicidade')
    const clicked = await evaluate(`(() => { const button = document.querySelector('#page-system .cfg-tab-pane button.btn-primary'); if (!button) return false; button.click(); button.click(); return true })()`)
    assert.equal(clicked, true)
    await waitFor(`document.querySelector('#page-system .toast')?.textContent?.includes('salvas com sucesso')`, 5000, 'confirmação')
    assert.equal(await requestCount('/api/settings/general', 'PUT'), 1)
  })

  let passed = 0
  const failures = []
  try {
    for (const item of tests) {
      try {
        await item.fn()
        passed++
        log(`[PASS] ${item.name}`)
      } catch (error) {
        failures.push({ name: item.name, error })
        log(`[FAIL] ${item.name}: ${error.message || String(error)}`)
      }
    }
    if (runtimeErrors.length) failures.push({ name: 'Erros não tratados do navegador', error: new Error(runtimeErrors.join(' | ')) })
    if (assetFailures.length) failures.push({ name: 'Falhas de assets', error: new Error(assetFailures.join(' | ')) })
    log(`Frontend browser behavior: ${passed}/${tests.length} scenarios passed`)
    if (failures.length) {
      const detail = failures.map(({ name, error }) => `${name}: ${error.stack || error.message || String(error)}`).join('\n\n')
      throw new Error(`${failures.length} frontend behavior check(s) failed\n${detail}`)
    }
  } finally {
    await browser.close()
    await fixtureServer.close()
    if (!keepArtifacts) await rm(fixture.fixtureRoot, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 })
    else log(`Behavior fixture kept at ${fixture.fixtureRoot}`)
  }
}

main().catch((error) => {
  console.error(error.stack || error.message || String(error))
  process.exitCode = 1
})
