export type OperatingMode = 'host' | 'gateway'
export type MetricsStreamState =
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'fallback'

export type ServiceKey =
  | 'manager'
  | 'daemon'
  | 'nftables'
  | 'unbound'
  | 'suricata'
  | 'dhcp'
  | 'networking'

export type DashboardLayoutPreset = 'compact' | 'mixed'

export interface DashboardInterface {
  name: string
  role: 'wan' | 'lan' | 'host' | 'loopback' | 'unassigned' | ''
  ipv4: string
  ipv6: readonly string[]
  mac: string
  up: boolean
  rxBytes: number
  txBytes: number
  rxDrops: number
  txDrops: number
  rxPps: number
  txPps: number
  rxMbps: number
  txMbps: number
  peakRxMbps: number
  speedMbps: number
}

export interface DashboardConntrack {
  total: number
  max: number
  tcp: number
  udp: number
}

export interface DashboardDNSPolicy {
  available: boolean
  source: string
  queriesTotal: number
  blockedTotal: number
  allowedTotal: number
  cacheHits: number
  recursive: number
  nxdomain: number
  categoryCache: number
  categoryRecursive: number
  categoryBlocked: number
  categoryNXDomain: number
  hitRatePct: number
  blockedRate: number
  allowedRate: number
}

export interface ServiceHealth {
  name: string
  pid: number
  active: boolean
  cpuPercent: number
  memoryMB: number
  error: string
  reported: boolean
}

export type ServiceHealthMap = Record<ServiceKey, ServiceHealth>

export interface DashboardMetrics {
  cpuPercent: number
  cpuCores: number
  cpuTemp: number
  cpuTempAvailable: boolean
  cpuTempSource: string
  loadAvg: readonly [number, number, number]
  memoryUsedMB: number
  memoryTotalMB: number
  memoryPercent: number
  diskUsedGB: number
  diskTotalGB: number
  diskPercent: number
  diskReadMbps: number
  diskWriteMbps: number
  uptimeSeconds: number
  interfaces: readonly DashboardInterface[]
  conntrack: DashboardConntrack
  services: Record<string, string>
  mode: OperatingMode
  gateway: string
  gatewayIPv6: string
  wanProbeReady: boolean
  wanRTTMs: number
  wanLossPct: number
  activeSockets: number
  lanClients: number
  lanLanMbps: number
  dns: string
  hostname: string
  osName: string
  kernelVersion: string
  processHealth: ServiceHealthMap
  dnsPolicy: DashboardDNSPolicy
  timestamp: number
  drops: number
  passes: number
}

export interface MetricsEnvelope {
  metrics: DashboardMetrics
  serverTimestamp: number
}

export interface ChartSample {
  timestamp: number
  rx: number
  tx: number
  lanRx: number
  lanTx: number
  diskRead: number
  diskWrite: number
  drops: number
  passes: number
  cpu: number
  load1: number
  load5: number
  load15: number
}

export interface SmoothedGauges {
  rx: number
  tx: number
  lanRx: number
  lanTx: number
  diskRead: number
  diskWrite: number
}

export interface SystemUpdatePackage {
  name: string
  version: string
  arch: string
}

export interface SystemUpdates {
  total: number
  security: number
  kernel: string
  packages: SystemUpdatePackage[]
  checkedAt: string
  refreshed: boolean
  stale: boolean
  warning: string
}

export type DashboardTimeRange =
  | 'live'
  | '15'
  | '60'
  | '360'
  | '1440'
  | '10080'
  | 'custom'

export interface DashboardTimelinePoint {
  timestamp: string
  samples: number
  cpu_percent: number
  memory_percent: number
  disk_percent: number
  rx_mbps: number
  tx_mbps: number
  traffic_available_samples: number
  rx_bytes: number
  tx_bytes: number
  lan_rx_mbps: number
  lan_tx_mbps: number
  lan_traffic_available_samples: number
  lan_rx_bytes: number
  lan_tx_bytes: number
  disk_read_mbps: number
  disk_write_mbps: number
  conntrack_total: number
  dns_available_samples: number
  dns_blocked: number
  dns_allowed: number
  // Peak fields — present when the backend has peak accumulator data.
  // Zero (or absent) means the row was recorded before this feature was added.
  rx_mbps_peak?: number
  tx_mbps_peak?: number
  lan_rx_mbps_peak?: number
  lan_tx_mbps_peak?: number
  disk_read_mbps_peak?: number
  disk_write_mbps_peak?: number
}

export interface DashboardTimelineResponse {
  from: string
  to: string
  bucket_seconds: number
  sample_interval_seconds: number
  security_source: string
  points: DashboardTimelinePoint[]
}

export interface DashboardTimelineQuery {
  timeRange: Exclude<DashboardTimeRange, 'live'>
  customFrom: string
  customTo: string
}
