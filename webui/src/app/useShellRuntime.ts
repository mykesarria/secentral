import { computed, readonly, ref, shallowRef } from 'vue'

import { fetchDashboardMetrics } from '@/features/dashboard/dashboard.api'
import {
  emptyDashboardMetrics,
  legacyInterfaceCards,
  normalizeMetricsEnvelope,
} from '@/features/dashboard/dashboard.utils'
import type {
  DashboardMetrics,
  MetricsStreamState,
} from '@/features/dashboard/types'
import { fetchSystemInfo } from '@/features/settings/settings.api'
import {
  publishDashboardInterfaces,
  publishDashboardSystem,
} from '@/shared/contracts/dashboard'

const metrics = ref<DashboardMetrics>(emptyDashboardMetrics())
// Chart ingestion is intentionally separated from the reactive dashboard
// snapshot. The realtime chart consumes every telemetry frame immediately,
// while the rest of the UI commits only changed metric groups over consecutive
// animation frames. This prevents one full Vue patch from stealing a 30 FPS
// chart frame every time a metrics snapshot arrives.
const realtimeMetrics = shallowRef<DashboardMetrics>(emptyDashboardMetrics())
const metricsReady = ref(false)
const metricsError = ref('')
const streamState = ref<MetricsStreamState>('connecting')
const clock = ref('--:--:--')
const dateLabel = ref('—')
const version = ref('')
const buildTime = ref('')
const commit = ref('')

let started = false
let disposed = false
let eventSource: EventSource | undefined
let reconnectTimer: number | undefined
let fallbackPollTimer: number | undefined
let clockTimer: number | undefined
let systemInfoTimer: number | undefined
let serverTimeOffset = 0
let pendingMetrics: DashboardMetrics | undefined
let metricsCommitIdle: number | undefined
let metricsCommitTimer: number | undefined

type DashboardIdleWindow = Window & {
  requestIdleCallback?: (
    callback: () => void,
    options?: { timeout?: number },
  ) => number
  cancelIdleCallback?: (handle: number) => void
}

const METRICS_COMMIT_KEYS = [
  'cpuPercent', 'cpuCores', 'cpuTemp', 'cpuTempAvailable', 'cpuTempSource',
  'loadAvg', 'uptimeSeconds', 'timestamp',
  'memoryUsedMB', 'memoryTotalMB', 'memoryPercent',
  'diskUsedGB', 'diskTotalGB', 'diskPercent', 'diskReadMbps', 'diskWriteMbps',
  'conntrack', 'dnsPolicy', 'dns', 'drops', 'passes',
  'interfaces', 'gateway', 'gatewayIPv6', 'wanProbeReady', 'wanRTTMs',
  'wanLossPct', 'activeSockets', 'lanClients', 'lanLanMbps', 'mode',
  'processHealth', 'services', 'hostname', 'osName', 'kernelVersion',
] as const satisfies ReadonlyArray<keyof DashboardMetrics>

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

function shortOSName(value: string): string {
  if (!value) return 'Linux'
  return value.split(' (')[0].replace(' GNU/Linux', '').trim() || 'Linux'
}

function formatVersion(value: string): string {
  const trimmed = value.trim()
  if (!trimmed) return 'v—'
  return trimmed.startsWith('v') ? trimmed : `v${trimmed}`
}

function publishSharedMetrics(next: DashboardMetrics) {
  publishDashboardInterfaces(legacyInterfaceCards(next.interfaces))
  publishDashboardSystem({
    hostname: next.hostname || '—',
    osName: next.osName || '—',
    kernelVersion: next.kernelVersion || '—',
  })
}

function shallowArrayEqual<T>(left: readonly T[], right: readonly T[]): boolean {
  return left.length === right.length && left.every((value, index) => Object.is(value, right[index]))
}

function shallowRecordEqual(
  left: Record<string, unknown>,
  right: Record<string, unknown>,
): boolean {
  const leftKeys = Object.keys(left)
  const rightKeys = Object.keys(right)
  return leftKeys.length === rightKeys.length &&
    leftKeys.every((key) => Object.is(left[key], right[key]))
}

function nestedRecordEqual(
  left: Record<string, Record<string, unknown>>,
  right: Record<string, Record<string, unknown>>,
): boolean {
  const leftKeys = Object.keys(left)
  const rightKeys = Object.keys(right)
  return leftKeys.length === rightKeys.length && leftKeys.every((key) => {
    const leftValue = left[key]
    const rightValue = right[key]
    return Boolean(rightValue) && shallowRecordEqual(leftValue, rightValue)
  })
}

function interfacesEqual(
  left: DashboardMetrics['interfaces'],
  right: DashboardMetrics['interfaces'],
): boolean {
  if (left.length !== right.length) return false
  return left.every((item, index) => {
    const candidate = right[index]
    if (!candidate) return false
    return item.name === candidate.name &&
      item.role === candidate.role &&
      item.ipv4 === candidate.ipv4 &&
      shallowArrayEqual(item.ipv6, candidate.ipv6) &&
      item.mac === candidate.mac &&
      item.up === candidate.up &&
      item.rxBytes === candidate.rxBytes &&
      item.txBytes === candidate.txBytes &&
      item.rxDrops === candidate.rxDrops &&
      item.txDrops === candidate.txDrops &&
      item.rxPps === candidate.rxPps &&
      item.txPps === candidate.txPps &&
      item.rxMbps === candidate.rxMbps &&
      item.txMbps === candidate.txMbps &&
      item.peakRxMbps === candidate.peakRxMbps &&
      item.speedMbps === candidate.speedMbps
  })
}

function metricValueEqual<K extends keyof DashboardMetrics>(
  key: K,
  current: DashboardMetrics[K],
  next: DashboardMetrics[K],
): boolean {
  if (Object.is(current, next)) return true
  switch (key) {
    case 'loadAvg':
      return shallowArrayEqual(
        current as DashboardMetrics['loadAvg'],
        next as DashboardMetrics['loadAvg'],
      )
    case 'interfaces':
      return interfacesEqual(
        current as DashboardMetrics['interfaces'],
        next as DashboardMetrics['interfaces'],
      )
    case 'conntrack':
    case 'dnsPolicy':
      return shallowRecordEqual(
        current as unknown as Record<string, unknown>,
        next as unknown as Record<string, unknown>,
      )
    case 'services':
      return shallowRecordEqual(
        current as DashboardMetrics['services'],
        next as DashboardMetrics['services'],
      )
    case 'processHealth':
      return nestedRecordEqual(
        current as unknown as Record<string, Record<string, unknown>>,
        next as unknown as Record<string, Record<string, unknown>>,
      )
    default:
      return false
  }
}

function assignMetric<K extends keyof DashboardMetrics>(
  key: K,
  next: DashboardMetrics,
) {
  if (metricValueEqual(key, metrics.value[key], next[key])) return
  metrics.value[key] = next[key]
}

function commitDashboardMetrics() {
  metricsCommitIdle = undefined
  if (metricsCommitTimer !== undefined) {
    window.clearTimeout(metricsCommitTimer)
    metricsCommitTimer = undefined
  }
  const next = pendingMetrics
  if (!next) return
  pendingMetrics = undefined

  // Commit all changed non-chart values in one Vue batch, but only when the
  // browser has an idle slice. The previous r7 implementation spread these
  // writes over five animation frames, creating five consecutive render/patch
  // opportunities and making the entire Dashboard visibly hitch.
  for (const key of METRICS_COMMIT_KEYS) assignMetric(key, next)
  publishSharedMetrics(next)

  // A newer telemetry snapshot may have arrived while Vue was committing.
  if (pendingMetrics) scheduleDashboardMetricsCommit(pendingMetrics)
}

function scheduleDashboardMetricsCommit(next: DashboardMetrics) {
  pendingMetrics = next
  if (metricsCommitIdle !== undefined || metricsCommitTimer !== undefined) return

  const idleWindow = window as DashboardIdleWindow
  if (typeof idleWindow.requestIdleCallback === 'function') {
    metricsCommitIdle = idleWindow.requestIdleCallback(
      commitDashboardMetrics,
      { timeout: 450 },
    )
    return
  }
  metricsCommitTimer = window.setTimeout(commitDashboardMetrics, 0)
}

function applyMetrics(next: DashboardMetrics, serverTimestamp = 0) {
  realtimeMetrics.value = next
  metricsReady.value = true
  metricsError.value = ''
  const timestamp = serverTimestamp || next.timestamp
  if (timestamp) serverTimeOffset = timestamp - Date.now()
  scheduleDashboardMetricsCommit(next)
}

async function loadMetricsOnce() {
  try {
    applyMetrics(await fetchDashboardMetrics())
  } catch (error) {
    metricsError.value = errorMessage(error)
  }
}

async function loadSystemInfo() {
  try {
    const info = await fetchSystemInfo()
    version.value = info.version || ''
    buildTime.value = info.buildTime || ''
    commit.value = info.commit || ''
  } catch {
    // Keep explicit unavailable placeholders. Never invent build metadata.
  }
}

function tickClock() {
  const date = new Date(Date.now() + serverTimeOffset)
  clock.value = date.toLocaleTimeString('pt-BR')
  dateLabel.value = date.toLocaleDateString('pt-BR', {
    weekday: 'short',
    day: '2-digit',
    month: 'short',
  }).replace(/\.$/, '')
}

function stopFallbackPolling() {
  if (fallbackPollTimer !== undefined) {
    window.clearInterval(fallbackPollTimer)
    fallbackPollTimer = undefined
  }
}

function startFallbackPolling() {
  streamState.value = 'fallback'
  if (fallbackPollTimer !== undefined) return
  void loadMetricsOnce()
  fallbackPollTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible') void loadMetricsOnce()
  }, 2_000)
}

function clearReconnectTimer() {
  if (reconnectTimer !== undefined) {
    window.clearTimeout(reconnectTimer)
    reconnectTimer = undefined
  }
}

function scheduleReconnect() {
  if (disposed || reconnectTimer !== undefined) return
  reconnectTimer = window.setTimeout(() => {
    reconnectTimer = undefined
    connectMetricsStream()
  }, 5_000)
}

function connectMetricsStream() {
  if (disposed) return
  if (typeof EventSource === 'undefined') {
    startFallbackPolling()
    return
  }

  clearReconnectTimer()
  eventSource?.close()
  streamState.value = metricsReady.value ? 'reconnecting' : 'connecting'
  eventSource = new EventSource('/api/ws/metrics')

  eventSource.onopen = () => {
    stopFallbackPolling()
    streamState.value = 'connected'
  }
  eventSource.onmessage = (event) => {
    try {
      const envelope = normalizeMetricsEnvelope(JSON.parse(event.data))
      applyMetrics(envelope.metrics, envelope.serverTimestamp)
    } catch {
      // Ignore a malformed frame and keep the stream alive.
    }
  }
  eventSource.onerror = () => {
    eventSource?.close()
    eventSource = undefined
    streamState.value = 'reconnecting'
    startFallbackPolling()
    scheduleReconnect()
  }
}

export function startShellRuntime() {
  if (started) return
  started = true
  disposed = false
  tickClock()
  clockTimer = window.setInterval(tickClock, 1_000)
  void loadMetricsOnce()
  void loadSystemInfo()
  systemInfoTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible') void loadSystemInfo()
  }, 5 * 60_000)
  connectMetricsStream()
}

export function stopShellRuntime() {
  disposed = true
  started = false
  eventSource?.close()
  eventSource = undefined
  clearReconnectTimer()
  stopFallbackPolling()
  if (clockTimer !== undefined) window.clearInterval(clockTimer)
  if (systemInfoTimer !== undefined) window.clearInterval(systemInfoTimer)
  const idleWindow = window as DashboardIdleWindow
  if (metricsCommitIdle !== undefined && typeof idleWindow.cancelIdleCallback === 'function') {
    idleWindow.cancelIdleCallback(metricsCommitIdle)
  }
  if (metricsCommitTimer !== undefined) window.clearTimeout(metricsCommitTimer)
  pendingMetrics = undefined
  metricsCommitIdle = undefined
  metricsCommitTimer = undefined
  clockTimer = undefined
  systemInfoTimer = undefined
}

const managerOnline = computed(
  () => metricsReady.value && metrics.value.processHealth.manager.active,
)
const daemonOnline = computed(
  () => metricsReady.value && metrics.value.processHealth.daemon.active,
)
const firewallOnline = computed(
  () => daemonOnline.value && metrics.value.processHealth.nftables.active,
)
const idsOnline = computed(
  () => metricsReady.value && metrics.value.processHealth.suricata.active,
)
const dnsOnline = computed(
  () => metricsReady.value && metrics.value.processHealth.unbound.active,
)
const modeLabel = computed(() =>
  metricsReady.value
    ? metrics.value.mode === 'gateway' ? 'Gateway' : 'Host'
    : '—',
)
const versionLabel = computed(() => formatVersion(version.value))
const osNameLabel = computed(() => shortOSName(metrics.value.osName))
const topbarStatus = computed(() => {
  if (streamState.value === 'connecting') {
    return { label: 'Conectando…', className: 'pill pill-info' }
  }
  if (streamState.value === 'reconnecting') {
    return { label: 'Reconectando…', className: 'pill pill-warn' }
  }
  if (streamState.value === 'fallback') {
    return {
      label: managerOnline.value && daemonOnline.value
        ? 'Atualização HTTP'
        : 'Atenção',
      className: 'pill pill-warn',
    }
  }
  if (!managerOnline.value || !daemonOnline.value) {
    return { label: 'Atenção', className: 'pill pill-warn' }
  }
  return { label: 'Conectado', className: 'pill pill-ok' }
})

export function useShellRuntimeState() {
  return {
    metrics: readonly(metrics),
    realtimeMetrics: readonly(realtimeMetrics),
    metricsReady: readonly(metricsReady),
    metricsError: readonly(metricsError),
    streamState: readonly(streamState),
    clock: readonly(clock),
    dateLabel: readonly(dateLabel),
    version: readonly(version),
    buildTime: readonly(buildTime),
    commit: readonly(commit),
    managerOnline,
    daemonOnline,
    firewallOnline,
    idsOnline,
    dnsOnline,
    modeLabel,
    versionLabel,
    osNameLabel,
    topbarStatus,
  }
}
