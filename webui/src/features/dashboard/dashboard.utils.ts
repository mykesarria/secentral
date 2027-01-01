import type {
  DashboardInterface,
  DashboardMetrics,
  DashboardTimelineResponse,
  MetricsEnvelope,
  OperatingMode,
  ServiceHealth,
  ServiceHealthMap,
  ServiceKey,
  SystemUpdates,
} from './types'
import type { DashboardInterfaceCard } from '@/shared/contracts/dashboard'

const serviceKeys: ServiceKey[] = [
  'manager',
  'daemon',
  'nftables',
  'unbound',
  'suricata',
  'dhcp',
  'networking',
]

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : {}
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function number(value: unknown): number {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function integer(value: unknown, fallback = 0): number {
  const parsed = Math.trunc(number(value))
  return Number.isFinite(parsed) ? parsed : fallback
}

function bool(value: unknown): boolean {
  return typeof value === 'boolean' ? value : false
}

export function normalizeMode(value: unknown): OperatingMode {
  return text(value).toLowerCase() === 'gateway' ? 'gateway' : 'host'
}

function serviceKeyForName(value: string): ServiceKey | undefined {
  const name = value.toLowerCase()
  if (name.includes('manager')) return 'manager'
  if (name.includes('netdaemon')) return 'daemon'
  if (name.includes('nftables')) return 'nftables'
  if (name.includes('unbound')) return 'unbound'
  if (name.includes('suricata')) return 'suricata'
  if (name.includes('secentral-dhcp') || name === 'dhcp') return 'dhcp'
  if (
    name.includes('networking') ||
    name.includes('networkmanager') ||
    name.includes('systemd-networkd') ||
    name.includes('wicked') ||
    name.includes('connman') ||
    name.includes('dhcpcd')
  ) return 'networking'
  return undefined
}

function emptyService(key: ServiceKey): ServiceHealth {
  return {
    name: key,
    pid: 0,
    active: false,
    cpuPercent: 0,
    memoryMB: 0,
    error: '',
    reported: false,
  }
}

export function emptyServiceHealthMap(): ServiceHealthMap {
  return Object.fromEntries(
    serviceKeys.map((key) => [key, emptyService(key)]),
  ) as ServiceHealthMap
}

function normalizeProcessHealth(value: unknown): ServiceHealthMap {
  const result = emptyServiceHealthMap()
  if (!Array.isArray(value)) return result

  for (const candidate of value) {
    const health = record(candidate)
    const name = text(health.name)
    const key = serviceKeyForName(name)
    if (!key) continue

    result[key] = {
      name,
      pid: integer(health.pid),
      active: bool(health.active),
      cpuPercent: number(health.cpu_percent),
      memoryMB: number(health.mem_mb),
      error: text(health.error),
      reported: true,
    }
  }
  return result
}

function normalizeInterface(value: unknown): DashboardInterface | undefined {
  const payload = record(value)
  const name = text(payload.name)
  if (!name) return undefined

  const rawRole = text(payload.role).toLowerCase()
  const role = ['wan', 'lan', 'host', 'loopback', 'unassigned'].includes(rawRole)
    ? rawRole as DashboardInterface['role']
    : ''

  return {
    name,
    role,
    ipv4: text(payload.ipv4),
    ipv6: Array.isArray(payload.ipv6)
      ? payload.ipv6.flatMap((item) => {
          const address = text(item)
          return address ? [address] : []
        })
      : [],
    mac: text(payload.mac),
    up: bool(payload.up),
    rxBytes: number(payload.rx_bytes),
    txBytes: number(payload.tx_bytes),
    rxDrops: number(payload.rx_drops),
    txDrops: number(payload.tx_drops),
    rxPps: number(payload.rx_pps),
    txPps: number(payload.tx_pps),
    rxMbps: number(payload.rx_mbps),
    txMbps: number(payload.tx_mbps),
    peakRxMbps: number(payload.peak_rx_mbps_1h),
    speedMbps: number(payload.speed_mbps),
  }
}

export function emptyDashboardMetrics(): DashboardMetrics {
  return {
    cpuPercent: 0,
    cpuCores: 0,
    cpuTemp: 0,
    cpuTempAvailable: false,
    cpuTempSource: '',
    loadAvg: [0, 0, 0],
    memoryUsedMB: 0,
    memoryTotalMB: 0,
    memoryPercent: 0,
    diskUsedGB: 0,
    diskTotalGB: 0,
    diskPercent: 0,
    diskReadMbps: 0,
    diskWriteMbps: 0,
    uptimeSeconds: 0,
    interfaces: [],
    conntrack: {
      total: 0,
      max: 262_144,
      tcp: 0,
      udp: 0,
    },
    services: {},
    mode: 'host',
    gateway: '',
    gatewayIPv6: '',
    wanProbeReady: false,
    wanRTTMs: 0,
    wanLossPct: 0,
    activeSockets: 0,
    lanClients: 0,
    lanLanMbps: 0,
    dns: '',
    hostname: '',
    osName: '',
    kernelVersion: '',
    processHealth: emptyServiceHealthMap(),
    dnsPolicy: {
      available: false,
      source: 'unbound-rpz',
      queriesTotal: 0,
      blockedTotal: 0,
      allowedTotal: 0,
      cacheHits: 0,
      recursive: 0,
      nxdomain: 0,
      categoryCache: 0,
      categoryRecursive: 0,
      categoryBlocked: 0,
      categoryNXDomain: 0,
      hitRatePct: 0,
      blockedRate: 0,
      allowedRate: 0,
    },
    timestamp: 0,
    drops: 0,
    passes: 0,
  }
}

export function normalizeDashboardMetrics(value: unknown): DashboardMetrics {
  const payload = record(value)
  const conntrack = record(payload.conntrack)
  const dnsPolicy = record(payload.dns_policy)
  const servicePayload = record(payload.services)
  const interfaces = Array.isArray(payload.interfaces)
    ? payload.interfaces.flatMap((candidate) => {
        const normalized = normalizeInterface(candidate)
        return normalized ? [normalized] : []
      })
    : []

  const rawLoad = Array.isArray(payload.load_avg) ? payload.load_avg : []
  const loadAvg: [number, number, number] = [
    number(rawLoad[0]),
    number(rawLoad[1]),
    number(rawLoad[2]),
  ]

  return {
    cpuPercent: number(payload.cpu_percent),
    cpuCores: integer(payload.cpu_cores),
    cpuTemp: number(payload.cpu_temp),
    cpuTempAvailable: typeof payload.cpu_temp_available === 'boolean'
      ? payload.cpu_temp_available && typeof payload.cpu_temp === 'number' && Number.isFinite(payload.cpu_temp)
      : number(payload.cpu_temp) > 0,
    cpuTempSource: text(payload.cpu_temp_source),
    loadAvg,
    memoryUsedMB: number(payload.mem_used_mb),
    memoryTotalMB: number(payload.mem_total_mb),
    memoryPercent: number(payload.mem_percent),
    diskUsedGB: number(payload.disk_used_gb),
    diskTotalGB: number(payload.disk_total_gb),
    diskPercent: number(payload.disk_percent),
    diskReadMbps: number(payload.disk_read_mbps),
    diskWriteMbps: number(payload.disk_write_mbps),
    uptimeSeconds: number(payload.uptime_s),
    interfaces,
    conntrack: {
      total: integer(conntrack.total),
      max: integer(conntrack.max, 262_144) || 262_144,
      // Accept the previous fields during a rolling update, but the current
      // daemon reports complete protocol totals through `tcp` and `udp`.
      tcp: integer(conntrack.tcp ?? conntrack.tcp_established),
      udp: integer(conntrack.udp ?? conntrack.udp_unreplied),
    },
    services: Object.fromEntries(
      Object.entries(servicePayload).map(([key, item]) => [
        key,
        text(item),
      ]),
    ),
    mode: normalizeMode(payload.mode),
    gateway: text(payload.gateway),
    gatewayIPv6: text(payload.gateway_ipv6),
    wanProbeReady: bool(payload.wan_probe_ready),
    wanRTTMs: number(payload.wan_rtt_ms),
    wanLossPct: number(payload.wan_loss_pct),
    activeSockets: integer(payload.active_sockets),
    lanClients: integer(payload.lan_clients),
    lanLanMbps: number(payload.lan_lan_mbps),
    dns: text(payload.dns),
    hostname: text(payload.hostname),
    osName: text(payload.os_name),
    kernelVersion: text(payload.kernel_version),
    processHealth: normalizeProcessHealth(payload.process_health),
    dnsPolicy: {
      available: bool(dnsPolicy.available),
      source: text(dnsPolicy.source, 'unbound-rpz'),
      queriesTotal: number(dnsPolicy.queries_total),
      blockedTotal: number(dnsPolicy.blocked_total),
      allowedTotal: number(dnsPolicy.allowed_total),
      cacheHits: number(dnsPolicy.cache_hits),
      recursive: number(dnsPolicy.recursive),
      nxdomain: number(dnsPolicy.nxdomain),
      categoryCache: number(dnsPolicy.category_cache),
      categoryRecursive: number(dnsPolicy.category_recursive),
      categoryBlocked: number(dnsPolicy.category_blocked),
      categoryNXDomain: number(dnsPolicy.category_nxdomain),
      hitRatePct: number(dnsPolicy.hit_rate_pct),
      blockedRate: number(dnsPolicy.blocked_rate),
      allowedRate: number(dnsPolicy.allowed_rate),
    },
    timestamp: number(payload.timestamp_ms),
    drops: number(dnsPolicy.blocked_rate ?? payload.drops),
    passes: number(dnsPolicy.allowed_rate ?? payload.passes),
  }
}

export function emptyDashboardTimeline(): DashboardTimelineResponse {
  return {
    from: '',
    to: '',
    bucket_seconds: 0,
    sample_interval_seconds: 30,
    security_source: 'unbound-rpz',
    points: [],
  }
}

export function normalizeDashboardTimeline(
  value: unknown,
): DashboardTimelineResponse {
  const payload = record(value)
  const points = Array.isArray(payload.points)
    ? payload.points.map((candidate) => {
        const point = record(candidate)
        return {
          timestamp: text(point.timestamp),
          samples: integer(point.samples),
          cpu_percent: number(point.cpu_percent),
          memory_percent: number(point.memory_percent),
          disk_percent: number(point.disk_percent),
          rx_mbps: number(point.rx_mbps),
          tx_mbps: number(point.tx_mbps),
          traffic_available_samples: integer(
            point.traffic_available_samples,
          ),
          rx_bytes: number(point.rx_bytes),
          tx_bytes: number(point.tx_bytes),
          lan_rx_mbps: number(point.lan_rx_mbps),
          lan_tx_mbps: number(point.lan_tx_mbps),
          lan_traffic_available_samples: integer(
            point.lan_traffic_available_samples,
          ),
          lan_rx_bytes: number(point.lan_rx_bytes),
          lan_tx_bytes: number(point.lan_tx_bytes),
          disk_read_mbps: number(point.disk_read_mbps),
          disk_write_mbps: number(point.disk_write_mbps),
          conntrack_total: number(point.conntrack_total),
          dns_available_samples: integer(
            point.dns_available_samples,
          ),
          dns_blocked: number(point.dns_blocked),
          dns_allowed: number(point.dns_allowed),
        }
      })
    : []

  return {
    from: text(payload.from),
    to: text(payload.to),
    bucket_seconds: integer(payload.bucket_seconds),
    sample_interval_seconds: integer(
      payload.sample_interval_seconds,
      30,
    ),
    security_source: text(payload.security_source, 'unbound-rpz'),
    points,
  }
}

export function normalizeMetricsEnvelope(value: unknown): MetricsEnvelope {
  const envelope = record(value)
  const payload =
    envelope.payload && typeof envelope.payload === 'object'
      ? envelope.payload
      : value
  return {
    metrics: normalizeDashboardMetrics(payload),
    serverTimestamp: number(envelope.ts),
  }
}

export function normalizeSystemUpdates(value: unknown): SystemUpdates {
  const payload = record(value)
  const packages = Array.isArray(payload.packages)
    ? payload.packages.flatMap((candidate) => {
        const item = record(candidate)
        const name = text(item.name)
        if (!name) return []
        return [{
          name,
          version: text(item.version),
          arch: text(item.arch),
        }]
      })
    : []

  return {
    total: integer(payload.total),
    security: integer(payload.security),
    kernel: text(payload.kernel),
    packages,
    checkedAt: text(payload.checked_at),
    refreshed: Boolean(payload.refreshed),
    stale: Boolean(payload.stale),
    warning: text(payload.warning),
  }
}

export function formatNumber(value: number): string {
  return Number(value).toLocaleString('pt-BR')
}

// Preserves the presentation used by the validated legacy dashboard.
export function formatBandwidth(mbps: number): string {
  if (!mbps || mbps <= 0) return '0.00 B/s'
  const bytesPerSecond = mbps * 1024 * 1024
  if (bytesPerSecond < 1024) return `${bytesPerSecond.toFixed(0)} B/s`
  if (bytesPerSecond < 1_048_576) {
    return `${(bytesPerSecond / 1024).toFixed(1)} KB/s`
  }
  if (bytesPerSecond >= 1_073_741_824) {
    return `${(bytesPerSecond / 1_073_741_824).toFixed(2)} GB/s`
  }
  return `${(bytesPerSecond / 1_048_576).toFixed(2)} MB/s`
}

export function formatDataSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(
    units.length - 1,
    Math.floor(Math.log(bytes) / Math.log(1024)),
  )
  const value = bytes / Math.pow(1024, index)
  const digits = index === 0 || value >= 100 ? 0 : value >= 10 ? 1 : 2
  return `${value.toFixed(digits)} ${units[index]}`
}

export function formatUptime(seconds: number): string {
  if (!seconds) return '—'
  const days = Math.floor(seconds / 86_400)
  const hours = Math.floor((seconds % 86_400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  return `${days > 0 ? `${days}d ` : ''}${hours}h ${minutes}m`
}

export function shortOSLabel(osName: string, version = ''): string {
  const normalizedVersion = version.trim()
  const versionLabel = normalizedVersion
    ? normalizedVersion.startsWith('v') ? normalizedVersion : `v${normalizedVersion}`
    : 'v—'
  if (!osName) return `${versionLabel} · Linux`
  const shortName = osName.split(' (')[0].replace(' GNU/Linux', '').trim()
  return `${versionLabel} · ${shortName || 'Linux'}`
}

export function primaryInterface(
  interfaces: readonly DashboardInterface[],
): DashboardInterface | undefined {
  return (
    interfaces.find((item) => item.role === 'wan' || item.role === 'host') ??
    interfaces.find(
      (item) => item.name !== 'lo' && item.role !== 'lan' && !item.name.includes('lan'),
    ) ??
    interfaces[0]
  )
}

export function lanInterface(
  interfaces: readonly DashboardInterface[],
  primary: DashboardInterface | undefined,
): DashboardInterface | undefined {
  return (
    interfaces.find((item) => item.role === 'lan') ??
    interfaces.find(
      (item) => item.name !== 'lo' && item.name !== primary?.name,
    ) ??
    primary
  )
}

export function legacyInterfaceCards(
  interfaces: readonly DashboardInterface[],
): DashboardInterfaceCard[] {
  return interfaces.map((item) => ({
    name: item.name,
    type:
      item.role === 'loopback' || item.name === 'lo'
        ? 'loop'
        : item.role === 'lan'
          ? 'LAN'
          : item.role === 'host'
            ? 'HOST'
            : item.role === 'wan'
              ? 'WAN'
              : 'iface',
    ip:
      [item.ipv4, preferredIPv6(item.ipv6)]
        .filter(Boolean)
        .join(' · ') || '—',
    mac: item.mac || '—',
    speed: item.speedMbps > 0 ? `${item.speedMbps}Mbps` : '—',
    mode: item.ipv4 || item.ipv6.length ? 'DHCP/Static' : '—',
    status: item.up ? 'up' : 'down',
    rx: formatBandwidth(item.rxMbps),
    tx: formatBandwidth(item.txMbps),
  }))
}

export function preferredIPv6(addresses: readonly string[]): string {
  return (
    addresses.find((address) => !address.toLowerCase().startsWith('fe80:')) ??
    addresses[0] ??
    ''
  )
}

export function clampPercent(value: number): number {
  return Math.min(100, Math.max(0, value))
}
