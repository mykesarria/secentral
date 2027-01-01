import {
  computed,
  onBeforeUnmount,
  onMounted,
  ref,
  watch,
} from 'vue'

import { useShellRuntimeState } from '@/app/useShellRuntime'
import { fetchIdsAlerts } from '@/features/ids-ips/idsIps.api'
import type { IdsAlertPage, IdsAlertTimeRange } from '@/features/ids-ips/types'
import { dashboardCopy } from './dashboard.copy'
import {
  fetchDashboardTimeline,
  fetchSystemUpdates,
} from './dashboard.api'
import {
  clampPercent,
  emptyDashboardTimeline,
  formatBandwidth,
  formatDataSize,
  formatNumber,
  formatUptime,
  preferredIPv6,
  primaryInterface,
} from './dashboard.utils'
import { useDashboardCharts } from './useDashboardCharts'
import type {
  ChartSample,
  DashboardInterface,
  DashboardMetrics,
  DashboardLayoutPreset,
  DashboardTimelinePoint,
  DashboardTimeRange,
  SystemUpdates,
} from './types'

const DASHBOARD_LAYOUT_STORAGE_KEY = 'secentral.dashboard.layout'

function initialDashboardLayout(): DashboardLayoutPreset {
  if (typeof window === 'undefined') return 'compact'
  const saved = window.localStorage.getItem(DASHBOARD_LAYOUT_STORAGE_KEY)
  return saved === 'mixed' || saved === 'compact' ? saved : 'compact'
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

const emptyUpdates = (): SystemUpdates => ({
  total: 0,
  security: 0,
  kernel: '',
  packages: [],
  checkedAt: '',
  refreshed: false,
  stale: false,
  warning: '',
})

const emptyIdsAlerts = (): IdsAlertPage => ({
  since: '', until: '', total: 0, period_total: 0, period_blocked: 0,
  period_alerted: 0, limit: 5, offset: 0, alerts: [], files_read: 0,
})

interface DashboardInterfaceRow {
  id: string
  name: string
  type: string
  traffic: string
  trafficPercent: number
  ip: string
  up: boolean
}

export function useDashboard() {
  const pageRoot = ref<HTMLElement | null>(null)
  const pageActive = ref(false)
  const {
    metrics,
    realtimeMetrics,
    metricsReady,
    metricsError,
    streamState,
  } = useShellRuntimeState()
  const chartSample = ref<ChartSample>({
    timestamp: 0,
    rx: 0,
    tx: 0,
    lanRx: 0,
    lanTx: 0,
    diskRead: 0,
    diskWrite: 0,
    drops: 0,
    passes: 0,
    cpu: 0,
    load1: 0,
    load5: 0,
    load15: 0,
  })
  let dnsCounterBaseline = false
  let previousDNSBlockedTotal = 0
  let previousDNSAllowedTotal = 0

  const chartTimeRange = ref<DashboardTimeRange>('live')
  const chartCustomFrom = ref('')
  const chartCustomTo = ref('')
  const chartTimeline = ref(emptyDashboardTimeline())
  const chartTimelineLoading = ref(false)
  const chartTimelineError = ref('')
  const chartIsLive = computed(() => chartTimeRange.value === 'live')
  const dashboardLayout = ref<DashboardLayoutPreset>(initialDashboardLayout())
  const compactLayout = computed(() => dashboardLayout.value === 'compact')
  const idsAlertHistory = ref<IdsAlertPage>(emptyIdsAlerts())
  const idsAlertPage = ref(1)
  const idsAlertLimit = 5
  const idsAlertsLoading = ref(false)
  const idsAlertsLoaded = ref(false)
  const idsAlertsError = ref('')

  const updates = ref<SystemUpdates>(emptyUpdates())
  const updatesLoaded = ref(false)
  const updatesLoading = ref(false)
  const forcedUpdateCheck = ref(false)
  const updateCheckFailed = ref(false)
  const updatesError = ref('')
  const updatesModalOpen = ref(false)
  const interfacesExpanded = ref(false)

  const mode = computed(() => metrics.value.mode)
  const gatewayMode = computed(() => mode.value === 'gateway')
  const dnsPolicy = computed(() => metrics.value.dnsPolicy)
  const cpuCores = computed(() => metrics.value.cpuCores)

  const {
    cpuCanvas,
    ioCanvas,
    loadCanvas,
    trafficCanvas,
    wanTrafficCanvas,
    lanTrafficCanvas,
    blockCanvas,
    dnsDonutCanvas,
    smoothed,
    chartSeriesVisibility,
    toggleChartSeries,
  } = useDashboardCharts(
    pageActive,
    chartSample,
    chartIsLive,
    chartTimeline,
    gatewayMode,
    compactLayout,
    dnsPolicy,
  )

  let activeObserver: MutationObserver | undefined
  let initialUpdatesTimer: number | undefined
  let updateFailureTimer: number | undefined
  let idsAlertsTimer: number | undefined
  let timelineRequest = 0
  let idsAlertsRequest = 0

  const mainInterface = computed(() =>
    primaryInterface(metrics.value.interfaces),
  )
  const lanInterfaces = computed(() =>
    metrics.value.interfaces.filter((item) => item.role === 'lan'),
  )
  const historicalSampleCount = computed(() =>
    chartTimeline.value.points.reduce(
      (total, point) => total + Math.max(0, point.samples),
      0,
    ),
  )
  const historicalDataReady = computed(
    () =>
      !chartTimelineLoading.value &&
      !chartTimelineError.value &&
      historicalSampleCount.value > 0,
  )

  function historicalAverage(
    select: (point: DashboardTimelinePoint) => number,
  ): number {
    let weightedTotal = 0
    let samples = 0
    for (const point of chartTimeline.value.points) {
      if (point.samples <= 0) continue
      weightedTotal += select(point) * point.samples
      samples += point.samples
    }
    return samples > 0 ? weightedTotal / samples : 0
  }

  const historicalRXBytes = computed(() =>
    chartTimeline.value.points.reduce(
      (total, point) => total + Math.max(0, point.rx_bytes),
      0,
    ),
  )
  const historicalTXBytes = computed(() =>
    chartTimeline.value.points.reduce(
      (total, point) => total + Math.max(0, point.tx_bytes),
      0,
    ),
  )
  const historicalTrafficAvailable = computed(() =>
    chartTimeline.value.points.some(
      (point) => point.traffic_available_samples > 0,
    ),
  )
  const historicalLANRXBytes = computed(() =>
    chartTimeline.value.points.reduce(
      (total, point) => total + Math.max(0, point.lan_rx_bytes),
      0,
    ),
  )
  const historicalLANTXBytes = computed(() =>
    chartTimeline.value.points.reduce(
      (total, point) => total + Math.max(0, point.lan_tx_bytes),
      0,
    ),
  )
  const historicalLANTrafficAvailable = computed(() =>
    chartTimeline.value.points.some(
      (point) => point.lan_traffic_available_samples > 0,
    ),
  )
  const historicalDNSBlocked = computed(() =>
    chartTimeline.value.points.reduce(
      (total, point) => total + Math.max(0, point.dns_blocked),
      0,
    ),
  )
  const historicalDNSAvailable = computed(() =>
    chartTimeline.value.points.some(
      (point) => point.dns_available_samples > 0,
    ),
  )

  // Pico de taxa (Mbps) no bucket mais alto — mesmo domínio que o modo ao vivo.
  // Permite que as cartas de métrica mostrem grandeza consistente ao trocar de período.
  const historicalPeakRX = computed(() =>
    chartTimeline.value.points.reduce((max, point) => {
      if (point.traffic_available_samples <= 0) return max
      return Math.max(max, point.rx_mbps)
    }, 0),
  )
  const historicalPeakTX = computed(() =>
    chartTimeline.value.points.reduce((max, point) => {
      if (point.traffic_available_samples <= 0) return max
      return Math.max(max, point.tx_mbps)
    }, 0),
  )
  const historicalPeakLANRX = computed(() =>
    chartTimeline.value.points.reduce((max, point) => {
      if (point.lan_traffic_available_samples <= 0) return max
      return Math.max(max, point.lan_rx_mbps)
    }, 0),
  )
  const historicalPeakLANTX = computed(() =>
    chartTimeline.value.points.reduce((max, point) => {
      if (point.lan_traffic_available_samples <= 0) return max
      return Math.max(max, point.lan_tx_mbps)
    }, 0),
  )
  const displayedCPUPercent = computed(() =>
    chartIsLive.value
      ? metrics.value.cpuPercent
      : historicalAverage((point) => point.cpu_percent),
  )
  const displayedMemoryPercent = computed(() =>
    chartIsLive.value
      ? metrics.value.memoryPercent
      : historicalAverage((point) => point.memory_percent),
  )
  const displayedDiskPercent = computed(() =>
    chartIsLive.value
      ? metrics.value.diskPercent
      : historicalAverage((point) => point.disk_percent),
  )
  const displayedConntrackTotal = computed(() =>
    chartIsLive.value
      ? metrics.value.conntrack.total
      : historicalAverage((point) => point.conntrack_total),
  )

  const rxLabel = computed(() =>
    gatewayMode.value ? 'WAN total' : 'Download',
  )
  const txLabel = computed(() =>
    gatewayMode.value ? 'LAN total' : 'Upload',
  )
  const rxCardLabel = computed(() => rxLabel.value)
  const txCardLabel = computed(() => txLabel.value)
  const trafficRXLabel = computed(() =>
    gatewayMode.value ? 'WAN entrada' : 'Download ↓',
  )
  const trafficTXLabel = computed(() =>
    gatewayMode.value ? 'WAN saída' : 'Upload ↑',
  )
  const trafficLANRXLabel = computed(() => 'LAN entrada')
  const trafficLANTXLabel = computed(() => 'LAN saída')

  const downloadValue = computed(() => {
    if (chartIsLive.value) {
      if (!metricsReady.value) return '—'
      return formatBandwidth(
        gatewayMode.value ? smoothed.rx + smoothed.tx : smoothed.rx,
      )
    }
    return historicalDataReady.value && historicalTrafficAvailable.value
      ? formatDataSize(
          gatewayMode.value
            ? historicalRXBytes.value + historicalTXBytes.value
            : historicalRXBytes.value,
        )
      : '—'
  })
  const uploadValue = computed(() => {
    if (chartIsLive.value) {
      if (!metricsReady.value) return '—'
      if (gatewayMode.value && !lanInterfaces.value.length) return '—'
      return formatBandwidth(
        gatewayMode.value ? smoothed.lanRx + smoothed.lanTx : smoothed.tx,
      )
    }
    const available = gatewayMode.value
      ? historicalLANTrafficAvailable.value
      : historicalTrafficAvailable.value
    return historicalDataReady.value && available
      ? formatDataSize(
          gatewayMode.value
            ? historicalLANRXBytes.value + historicalLANTXBytes.value
            : historicalTXBytes.value,
        )
      : '—'
  })
  const wanTrafficDetail = computed(() => {
    if (!chartIsLive.value) {
      if (!historicalDataReady.value || !historicalTrafficAvailable.value)
        return 'Sem contadores de tráfego no período'
      if (gatewayMode.value) {
        // Gateway: total já está no número grande (download card = WAN total)
        const totalBytes = historicalRXBytes.value + historicalTXBytes.value
        const avgDown = formatBandwidth(historicalAverage((p) => p.rx_mbps))
        const avgUp = formatBandwidth(historicalAverage((p) => p.tx_mbps))
        return `${formatDataSize(totalBytes)} · ↓${avgDown} ↑${avgUp} médio`
      }
      // Host: número grande = total RX; subtexto = médio · pico
      const avgRX = historicalAverage((p) => p.rx_mbps)
      const peakRX = historicalPeakRX.value
      const avgLabel = formatBandwidth(avgRX)
      const peakLabel = formatBandwidth(peakRX)
      return `${formatBandwidth(avgRX) === peakLabel
        ? `${avgLabel} médio`
        : `${avgLabel} médio · pico: ${peakLabel}`}`
    }
    if (!metricsReady.value || !mainInterface.value) return '—'
    const rxLabel = gatewayMode.value ? 'RX' : 'Entrada'
    const txLabel = gatewayMode.value ? 'TX' : 'Saída'
    return `${rxLabel} ${formatBandwidth(smoothed.rx)} · ${txLabel} ${formatBandwidth(smoothed.tx)}`
  })
  const lanTrafficDetail = computed(() => {
    if (!chartIsLive.value) {
      if (gatewayMode.value) {
        // Gateway mode: card de LAN
        if (!historicalDataReady.value || !historicalLANTrafficAvailable.value)
          return 'Sem histórico LAN neste período'
        const totalBytes = historicalLANRXBytes.value + historicalLANTXBytes.value
        const avgRX = historicalAverage((p) => p.lan_rx_mbps)
        const avgTX = historicalAverage((p) => p.lan_tx_mbps)
        return `${formatDataSize(totalBytes)} · ↓${formatBandwidth(avgRX)} ↑${formatBandwidth(avgTX)} médio`
      }
      // Host mode: card de Upload (TX da interface principal)
      if (!historicalDataReady.value || !historicalTrafficAvailable.value)
        return 'Sem contadores de tráfego no período'
      const avgTX = historicalAverage((p) => p.tx_mbps)
      const peakTX = historicalPeakTX.value
      const avgLabel = formatBandwidth(avgTX)
      const peakLabel = formatBandwidth(peakTX)
      return avgLabel === peakLabel
        ? `${avgLabel} médio`
        : `${avgLabel} médio · pico: ${peakLabel}`
    }
    // Live mode: em host mode não há LAN — o número grande já mostra TX.
    if (!gatewayMode.value) return '—'
    // Gateway mode: mostra RX+TX da LAN
    if (!metricsReady.value || !lanInterfaces.value.length) {
      return 'Interface LAN não configurada'
    }
    return `RX ${formatBandwidth(smoothed.lanRx)} · TX ${formatBandwidth(smoothed.lanTx)}`
  })
  const dnsBlockedLabel = computed(() => {
    if (!chartIsLive.value) {
      return historicalDataReady.value && historicalDNSAvailable.value
        ? formatNumber(historicalDNSBlocked.value)
        : '—'
    }
    return metricsReady.value && metrics.value.dnsPolicy.available
      ? formatNumber(metrics.value.dnsPolicy.blockedTotal)
      : '—'
  })
  const dnsBlockedSublabel = computed(() => {
    if (!chartIsLive.value) {
      return historicalDNSAvailable.value
        ? 'RPZ · observado no período'
        : 'Sem amostras do Unbound/RPZ'
    }
    return metrics.value.dnsPolicy.available
      ? 'RPZ · desde o início do Unbound'
      : 'Unbound/RPZ indisponível'
  })
  const idsAlertsLabel = computed(() =>
    idsAlertsLoaded.value ? formatNumber(idsAlertHistory.value.period_total) : '—',
  )
  const idsAlertsSublabel = computed(() => {
    if (idsAlertsError.value) return 'Histórico EVE indisponível'
    if (idsAlertsLoading.value && !idsAlertsLoaded.value) return 'Lendo eventos do Suricata…'
    const blocked = formatNumber(idsAlertHistory.value.period_blocked)
    return chartIsLive.value
      ? `${blocked} bloqueado(s) · últimos 15 min`
      : `${blocked} bloqueado(s) no período`
  })
  const idsAlertPages = computed(() => Math.max(
    1,
    Math.ceil(idsAlertHistory.value.total / idsAlertLimit),
  ))

  const chartPeriodLabel = computed(() => {
    const labels: Record<DashboardTimeRange, string> = {
      live: 'Ao vivo',
      '15': 'Últimos 15 minutos',
      '60': 'Última 1 hora',
      '360': 'Últimas 6 horas',
      '1440': 'Últimas 24 horas',
      '10080': 'Últimos 7 dias',
      custom: 'Período personalizado',
    }
    return labels[chartTimeRange.value]
  })
  const chartPeriodDetail = computed(() => {
    if (chartIsLive.value) {
      return 'Atualização contínua · métricas atuais'
    }
    if (chartTimelineLoading.value) return 'Carregando histórico…'
    if (chartTimelineError.value) return chartTimelineError.value
    const populated = chartTimeline.value.points.filter(
      (point) => point.samples > 0,
    ).length
    return `${populated} de ${chartTimeline.value.points.length} intervalos com amostras`
  })
  const dnsChartAvailable = computed(() =>
    chartIsLive.value
      ? metricsReady.value && metrics.value.dnsPolicy.available
      : chartTimeline.value.points.some(
          (point) => point.dns_available_samples > 0,
        ),
  )
  const dnsChartSourceLabel = computed(() =>
    dnsChartAvailable.value ? 'RPZ' : 'RPZ sem dados',
  )
  const dnsChartEmptyMessage = computed(() =>
    chartIsLive.value
      ? 'Aguardando métricas do Unbound/RPZ.'
      : 'Sem amostras do Unbound/RPZ neste período.',
  )

  const cpuPercent = computed(() =>
    clampPercent(Math.round(displayedCPUPercent.value)),
  )
  const cpuSummary = computed(() => {
    if (!chartIsLive.value) {
      return historicalDataReady.value
        ? `${Math.round(displayedCPUPercent.value)}% em média`
        : '—'
    }
    return metricsReady.value
      ? `${metrics.value.cpuCores
          ? `${metrics.value.cpuCores} cores · `
          : ''}${Math.round(metrics.value.cpuPercent)}%`
      : '—'
  })
  const cpuColor = computed(() =>
    displayedCPUPercent.value > 70 ? 'var(--red3)' : 'var(--blue3)',
  )

  const temperaturePercent = computed(() =>
    metrics.value.cpuTempAvailable ? clampPercent(metrics.value.cpuTemp) : 0,
  )
  const temperatureLabel = computed(() =>
    metricsReady.value
      ? metrics.value.cpuTempAvailable
        ? `${metrics.value.cpuTemp.toFixed(0)}°C`
        : 'N/A'
      : '—',
  )
  const temperatureDescription = computed(() =>
    !metricsReady.value
      ? dashboardCopy.system.temperatureWaiting
      : metrics.value.cpuTempAvailable
        ? `${dashboardCopy.system.temperatureCurrent}${metrics.value.cpuTempSource ? ` · ${metrics.value.cpuTempSource}` : ''}`
        : dashboardCopy.system.temperatureUnavailable,
  )
  const temperatureColor = computed(() =>
    metrics.value.cpuTemp > 80
      ? 'var(--red3)'
      : metrics.value.cpuTemp > 60
        ? 'var(--amber3)'
        : 'var(--purple2)',
  )

  const memoryPercent = computed(() =>
    clampPercent(Math.round(displayedMemoryPercent.value)),
  )
  const memoryLabel = computed(() => {
    if (!chartIsLive.value) {
      return historicalDataReady.value
        ? `${Math.round(displayedMemoryPercent.value)}% em média`
        : '—'
    }
    if (!metricsReady.value || metrics.value.memoryTotalMB <= 0) return '—'
    return `${(metrics.value.memoryUsedMB / 1024).toFixed(1)} GB / ${(
      metrics.value.memoryTotalMB / 1024
    ).toFixed(1)} GB`
  })
  const memoryTotalLabel = computed(() =>
    metricsReady.value && metrics.value.memoryTotalMB > 0
      ? `${(metrics.value.memoryTotalMB / 1024).toFixed(1)} GB total`
      : '—',
  )
  const memoryColor = computed(() =>
    displayedMemoryPercent.value > 80
      ? 'var(--red3)'
      : 'var(--teal2)',
  )

  const diskPercent = computed(() =>
    clampPercent(Math.round(displayedDiskPercent.value)),
  )
  const diskLabel = computed(() => {
    if (!chartIsLive.value) {
      return historicalDataReady.value
        ? `${Math.round(displayedDiskPercent.value)}% em média`
        : '—'
    }
    if (!metricsReady.value || metrics.value.diskTotalGB <= 0) return '—'
    return `${metrics.value.diskUsedGB.toFixed(
      0,
    )} GB / ${metrics.value.diskTotalGB.toFixed(0)} GB`
  })
  const diskTotalLabel = computed(() =>
    metricsReady.value && metrics.value.diskTotalGB > 0
      ? `${metrics.value.diskTotalGB.toFixed(0)} GB total`
      : '—',
  )
  const diskColor = computed(() =>
    displayedDiskPercent.value > 85
      ? 'var(--red3)'
      : 'var(--green3)',
  )
  const uptimeLabel = computed(() =>
    metricsReady.value
      ? formatUptime(metrics.value.uptimeSeconds)
      : '—',
  )
  const diskIOLabel = computed(() => {
    if (!chartIsLive.value) {
      if (!historicalDataReady.value) return '— / —'
      return `${formatBandwidth(
        historicalAverage((point) => point.disk_read_mbps),
      )} / ${formatBandwidth(
        historicalAverage((point) => point.disk_write_mbps),
      )} · média`
    }
    return metricsReady.value
      ? `${formatBandwidth(smoothed.diskRead)} / ${formatBandwidth(
          smoothed.diskWrite,
        )}`
      : '— / —'
  })

  const conntrackPercent = computed(() =>
    clampPercent(
      (displayedConntrackTotal.value /
        (metrics.value.conntrack.max || 262_144)) *
        100,
    ),
  )
  const conntrackColor = computed(() =>
    conntrackPercent.value > 80
      ? 'var(--red3)'
      : conntrackPercent.value > 50
        ? 'var(--amber3)'
        : 'var(--green3)',
  )
  const conntrackPillClass = computed(() =>
    conntrackPercent.value > 50 ? 'pill-warn' : 'pill-ok',
  )
  const conntrackPercentLabel = computed(() =>
    metricsReady.value ? `${conntrackPercent.value.toFixed(1)}%` : '—',
  )
  const conntrackActiveLabel = computed(() =>
    chartIsLive.value
      ? metricsReady.value
        ? formatNumber(metrics.value.conntrack.total)
        : '—'
      : historicalDataReady.value
        ? formatNumber(Math.round(displayedConntrackTotal.value))
        : '—',
  )
  const conntrackActiveCaption = computed(() =>
    chartIsLive.value ? 'Ativas' : 'Média',
  )
  const conntrackMaxLabel = computed(() =>
    metricsReady.value
      ? `${formatNumber(metrics.value.conntrack.max)} max`
      : '— max',
  )
  const conntrackTCPLabel = computed(() =>
    metricsReady.value
      ? formatNumber(metrics.value.conntrack.tcp)
      : '—',
  )
  const conntrackUDPLabel = computed(() =>
    metricsReady.value
      ? formatNumber(metrics.value.conntrack.udp)
      : '—',
  )

  function interfaceRoleLabel(networkInterface: DashboardInterface): string {
    if (networkInterface.role === 'wan') return 'WAN'
    if (networkInterface.role === 'lan') return 'LAN'
    if (networkInterface.role === 'host') return 'HOST'
    return networkInterface.role === 'unassigned' ? 'OUTRA' : 'IFACE'
  }
  function interfaceTrafficPercent(networkInterface: DashboardInterface): number {
    if (!metricsReady.value || networkInterface.speedMbps <= 0) return 0
    return Math.min(
      100,
      Math.max(
        0.5,
        ((networkInterface.rxMbps + networkInterface.txMbps) /
          networkInterface.speedMbps) * 100,
      ),
    )
  }
  const interfaceRows = computed<DashboardInterfaceRow[]>(() =>
    metrics.value.interfaces
      .filter((item) => item.role !== 'loopback' && item.name !== 'lo')
      .map((item) => ({
        id: item.name,
        name: item.name,
        type: interfaceRoleLabel(item),
        traffic: metricsReady.value
          ? `RX ${formatBandwidth(item.rxMbps)} · TX ${formatBandwidth(item.txMbps)}`
          : '—',
        trafficPercent: interfaceTrafficPercent(item),
        ip: [item.ipv4, preferredIPv6(item.ipv6)].filter(Boolean).join(' · ') || '—',
        up: item.up,
      })),
  )
  const visibleInterfaceRows = computed(() =>
    interfacesExpanded.value ? interfaceRows.value : interfaceRows.value.slice(0, 3),
  )
  const hiddenInterfaceCount = computed(() =>
    Math.max(0, interfaceRows.value.length - 3),
  )
  const interfaceCountLabel = computed(() => {
    const total = interfaceRows.value.length
    if (!total) return 'Sem interfaces detectadas'
    const active = interfaceRows.value.filter((item) => item.up).length
    return `${active}/${total} ativas`
  })
  function toggleInterfacesExpanded() {
    interfacesExpanded.value = !interfacesExpanded.value
  }
  const interfaceIP = computed(() => {
    const networkInterface = mainInterface.value
    if (!networkInterface) return '—'
    return [networkInterface.ipv4, preferredIPv6(networkInterface.ipv6)]
      .filter(Boolean)
      .join(' · ') || '—'
  })
  const gatewayLabel = computed(
    () =>
      [metrics.value.gateway, metrics.value.gatewayIPv6]
        .filter(Boolean)
        .join(' · ') || '—',
  )
  const dnsLabel = computed(() => metrics.value.dns || '—')

  const updateNormalCount = computed(() =>
    Math.max(0, updates.value.total - updates.value.security),
  )
  const updatesTotalLabel = computed(() =>
    updatesLoaded.value ? formatNumber(updates.value.total) : '—',
  )
  const updatesSecurityLabel = computed(() =>
    updatesLoaded.value
      ? `${formatNumber(updates.value.security)} CRÍTICOS`
      : '—',
  )
  const updatesNormalLabel = computed(() =>
    updatesLoaded.value
      ? `${formatNumber(updateNormalCount.value)} PENDENTES`
      : '—',
  )
  const updatesKernelLabel = computed(
    () => updates.value.kernel || '—',
  )
  const updateCheckLabel = computed(() => {
    if (forcedUpdateCheck.value) return 'Verificando...'
    if (updateCheckFailed.value) return 'Falhou'
    return 'Verificar agora'
  })

  // Load Average
  const load1 = computed(() => metrics.value.loadAvg ? metrics.value.loadAvg[0] : 0)
  const load5 = computed(() => metrics.value.loadAvg ? metrics.value.loadAvg[1] : 0)
  const load15 = computed(() => metrics.value.loadAvg ? metrics.value.loadAvg[2] : 0)
  const load1Label = computed(() => load1.value.toFixed(2))
  const load5Label = computed(() => load5.value.toFixed(2))
  const load15Label = computed(() => load15.value.toFixed(2))
  const loadSummary = computed(() => `${load1Label.value} · ${load5Label.value} · ${load15Label.value}`)

  // Top Card Micro-metrics (Download / Upload)
  function formatPPS(pps: number): string {
    if (pps >= 1000) return `${(pps / 1000).toFixed(1)} kpps`
    return `${Math.round(pps)} pps`
  }
  const rxPpsLabel = computed(() => {
    if (!metricsReady.value) return '—'
    const iface = mainInterface.value
    return iface ? formatPPS(iface.rxPps || 0) : '—'
  })
  const txPpsLabel = computed(() => {
    if (!metricsReady.value) return '—'
    const iface = mainInterface.value
    return iface ? formatPPS(iface.txPps || 0) : '—'
  })
  const lanRxPpsLabel = computed(() => {
    if (!metricsReady.value) return '—'
    const total = lanInterfaces.value.reduce((s, i) => s + (i.rxPps || 0), 0)
    return formatPPS(total)
  })
  const lanTxPpsLabel = computed(() => {
    if (!metricsReady.value) return '—'
    const total = lanInterfaces.value.reduce((s, i) => s + (i.txPps || 0), 0)
    return formatPPS(total)
  })
  const wanLatencyLabel = computed(() => {
    if (!metricsReady.value || !metrics.value.wanProbeReady) return '—'
    const latency = metrics.value.wanRTTMs
    return `${latency < 10 ? latency.toFixed(1) : latency.toFixed(0)} ms`
  })
  const wanLossLabel = computed(() =>
    metricsReady.value && metrics.value.wanProbeReady
      ? `${metrics.value.wanLossPct.toFixed(1)}%`
      : '—',
  )
  const hostActiveSocketsLabel = computed(() => {
    if (!metricsReady.value) return '—'
    return `${metrics.value.activeSockets}`
  })
  const lanActiveHostsLabel = computed(() => {
    if (!metricsReady.value) return '—'
    return `${metrics.value.lanClients} host${metrics.value.lanClients === 1 ? '' : 's'}`
  })
  const lanInterTrafficLabel = computed(() => {
    if (!metricsReady.value || !lanInterfaces.value.length) return '—'
    return formatBandwidth(metrics.value.lanLanMbps)
  })
  const hostDropsLabel = computed(() => {
    if (!metricsReady.value || !mainInterface.value) return '—'
    return `${formatNumber(mainInterface.value.rxDrops)} pkts`
  })
  const hostPeakLabel = computed(() => {
    if (!metricsReady.value || !mainInterface.value) return '—'
    return formatBandwidth(mainInterface.value.peakRxMbps)
  })

  // DNS Donut detailed metrics
  const dnsCacheHits = computed(() => metrics.value.dnsPolicy?.categoryCache || 0)
  const dnsRecursive = computed(() => metrics.value.dnsPolicy?.categoryRecursive || 0)
  const dnsBlocked = computed(() => metrics.value.dnsPolicy?.categoryBlocked || 0)
  const dnsNXDomain = computed(() => metrics.value.dnsPolicy?.categoryNXDomain || 0)
  const dnsTotalQueries = computed(() =>
    dnsCacheHits.value + dnsRecursive.value + dnsBlocked.value + dnsNXDomain.value,
  )
  const dnsHitRate = computed(() => {
    if (metrics.value.dnsPolicy?.hitRatePct > 0) return metrics.value.dnsPolicy.hitRatePct
    if (dnsTotalQueries.value > 0) {
      return Math.round((dnsCacheHits.value / dnsTotalQueries.value) * 1000) / 10
    }
    return 0
  })
  const dnsHitRateLabel = computed(() => `${dnsHitRate.value.toFixed(1)}%`)
  const dnsCacheHitsLabel = computed(() => formatNumber(dnsCacheHits.value))
  const dnsRecursiveLabel = computed(() => formatNumber(dnsRecursive.value))
  const dnsBlockedCountLabel = computed(() => formatNumber(dnsBlocked.value))
  const dnsNXDomainLabel = computed(() => formatNumber(dnsNXDomain.value))

  function syncPageActivity() {
    pageActive.value = Boolean(
      pageRoot.value?.classList.contains('active'),
    )
  }

  function syncChartSample(next: DashboardMetrics) {
    const primary = primaryInterface(next.interfaces)
    const lan = next.interfaces
      .filter((item) => item.role === 'lan')
      .reduce(
        (total, item) => ({
          rx: total.rx + item.rxMbps,
          tx: total.tx + item.txMbps,
        }),
        { rx: 0, tx: 0 },
      )

    // DNS is a discrete event count, not a continuous physical rate. Build the
    // live chart from monotonic cumulative counters so every sampled point is
    // an exact integer (0, 1, 2...), matching the historical timeline model.
    // The chart renderer may curve the segment between samples for readability,
    // but the sampled values and tooltip values remain exact counts.
    let dnsBlockedSample = 0
    let dnsAllowedSample = 0
    const dns = next.dnsPolicy
    if (dns?.available) {
      const blockedTotal = Math.max(0, Math.trunc(dns.blockedTotal || 0))
      const allowedTotal = Math.max(0, Math.trunc(dns.allowedTotal || 0))
      if (
        dnsCounterBaseline &&
        blockedTotal >= previousDNSBlockedTotal &&
        allowedTotal >= previousDNSAllowedTotal
      ) {
        dnsBlockedSample = blockedTotal - previousDNSBlockedTotal
        dnsAllowedSample = allowedTotal - previousDNSAllowedTotal
      }
      previousDNSBlockedTotal = blockedTotal
      previousDNSAllowedTotal = allowedTotal
      dnsCounterBaseline = true
    } else {
      dnsCounterBaseline = false
      previousDNSBlockedTotal = 0
      previousDNSAllowedTotal = 0
    }

    chartSample.value = {
      timestamp: next.timestamp || Date.now(),
      rx: primary?.rxMbps || 0,
      tx: primary?.txMbps || 0,
      lanRx: lan.rx,
      lanTx: lan.tx,
      diskRead: next.diskReadMbps,
      diskWrite: next.diskWriteMbps,
      drops: dnsBlockedSample,
      passes: dnsAllowedSample,
      cpu: next.cpuPercent,
      load1: next.loadAvg?.[0] || 0,
      load5: next.loadAvg?.[1] || 0,
      load15: next.loadAvg?.[2] || 0,
    }
  }

  function toLocalDateTimeInput(date: Date): string {
    const offset = date.getTimezoneOffset() * 60_000
    return new Date(date.getTime() - offset).toISOString().slice(0, 19)
  }

  function ensureChartCustomDefaults() {
    if (chartCustomFrom.value && chartCustomTo.value) return
    const end = new Date()
    const start = new Date(end.getTime() - 60 * 60 * 1000)
    chartCustomFrom.value = toLocalDateTimeInput(start)
    chartCustomTo.value = toLocalDateTimeInput(end)
  }

  async function loadIdsAlerts() {
    if (chartTimeRange.value === 'custom' && (!chartCustomFrom.value || !chartCustomTo.value)) return
    const request = ++idsAlertsRequest
    idsAlertsLoading.value = true
    idsAlertsError.value = ''
    const timeRange: IdsAlertTimeRange = chartTimeRange.value === 'live'
      ? '15'
      : chartTimeRange.value
    try {
      const result = await fetchIdsAlerts({
        timeRange,
        customFrom: chartCustomFrom.value,
        customTo: chartCustomTo.value,
        page: idsAlertPage.value,
        limit: idsAlertLimit,
      })
      if (request !== idsAlertsRequest) return
      idsAlertHistory.value = result
      idsAlertsLoaded.value = true
      const pages = Math.max(1, Math.ceil(result.total / idsAlertLimit))
      if (idsAlertPage.value > pages) {
        idsAlertPage.value = pages
        void loadIdsAlerts()
      }
    } catch (error) {
      if (request !== idsAlertsRequest) return
      idsAlertsError.value = errorMessage(error)
    } finally {
      if (request === idsAlertsRequest) idsAlertsLoading.value = false
    }
  }

  function setIdsAlertPage(page: number) {
    const next = Math.min(idsAlertPages.value, Math.max(1, page))
    if (next === idsAlertPage.value) return
    idsAlertPage.value = next
    void loadIdsAlerts()
  }

  async function loadChartTimeline() {
    const timeRange = chartTimeRange.value
    if (timeRange === 'live') return
    if (
      timeRange === 'custom' &&
      (!chartCustomFrom.value || !chartCustomTo.value)
    ) {
      return
    }
    const request = ++timelineRequest
    chartTimelineLoading.value = true
    chartTimelineError.value = ''
    try {
      const timeline = await fetchDashboardTimeline({
        timeRange,
        customFrom: chartCustomFrom.value,
        customTo: chartCustomTo.value,
      })
      if (request !== timelineRequest) return
      chartTimeline.value = timeline
    } catch (error) {
      if (request !== timelineRequest) return
      chartTimelineError.value = errorMessage(error)
    } finally {
      if (request === timelineRequest) {
        chartTimelineLoading.value = false
      }
    }
  }

  function setChartTimeRange(value: DashboardTimeRange) {
    if (chartTimeRange.value === value) return
    chartTimeRange.value = value
    chartTimelineError.value = ''
    if (value === 'live') {
      timelineRequest += 1
      chartTimelineLoading.value = false
      idsAlertPage.value = 1
      void loadIdsAlerts()
      return
    }
    if (value === 'custom') ensureChartCustomDefaults()
    idsAlertPage.value = 1
    void loadChartTimeline()
    void loadIdsAlerts()
  }

  function setDashboardLayout(value: DashboardLayoutPreset) {
    const normalized = value === 'mixed' ? 'mixed' : 'compact'
    dashboardLayout.value = normalized
    window.localStorage.setItem(DASHBOARD_LAYOUT_STORAGE_KEY, normalized)
  }

  function setChartCustomFrom(value: string) {
    chartCustomFrom.value = value
    if (
      chartTimeRange.value === 'custom' &&
      chartCustomFrom.value &&
      chartCustomTo.value
    ) {
      void loadChartTimeline()
      idsAlertPage.value = 1
      void loadIdsAlerts()
    }
  }

  function setChartCustomTo(value: string) {
    chartCustomTo.value = value
    if (
      chartTimeRange.value === 'custom' &&
      chartCustomFrom.value &&
      chartCustomTo.value
    ) {
      void loadChartTimeline()
      idsAlertPage.value = 1
      void loadIdsAlerts()
    }
  }


  async function loadUpdates(force = false) {
    if (updatesLoading.value) return
    updatesLoading.value = true
    forcedUpdateCheck.value = force
    updateCheckFailed.value = false
    updatesError.value = ''

    try {
      updates.value = await fetchSystemUpdates(force)
      updatesLoaded.value = true
      updatesError.value = updates.value.warning
    } catch (error) {
      updatesError.value = errorMessage(error)
      if (force) {
        updateCheckFailed.value = true
        if (updateFailureTimer) window.clearTimeout(updateFailureTimer)
        updateFailureTimer = window.setTimeout(() => {
          updateCheckFailed.value = false
        }, 3000)
      }
    } finally {
      updatesLoading.value = false
      forcedUpdateCheck.value = false
    }
  }

  function openUpdatesModal() {
    updatesModalOpen.value = true
  }

  function closeUpdatesModal() {
    updatesModalOpen.value = false
  }

  watch(
    realtimeMetrics,
    (next) => syncChartSample(next),
    { immediate: true },
  )

  onMounted(() => {
    if (pageRoot.value) {
      activeObserver = new MutationObserver(syncPageActivity)
      activeObserver.observe(pageRoot.value, {
        attributes: true,
        attributeFilter: ['class'],
      })
      syncPageActivity()
    }

    void loadIdsAlerts()
    idsAlertsTimer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void loadIdsAlerts()
    }, 15_000)
    initialUpdatesTimer = window.setTimeout(() => {
      void loadUpdates(false)
    }, 500)
  })

  onBeforeUnmount(() => {
    activeObserver?.disconnect()
    if (initialUpdatesTimer) window.clearTimeout(initialUpdatesTimer)
    if (updateFailureTimer) window.clearTimeout(updateFailureTimer)
    if (idsAlertsTimer) window.clearInterval(idsAlertsTimer)
  })

  return {
    pageRoot,
    pageActive,
    cpuCanvas,
    ioCanvas,
    loadCanvas,
    trafficCanvas,
    wanTrafficCanvas,
    lanTrafficCanvas,
    blockCanvas,
    dnsDonutCanvas,
    chartSeriesVisibility,
    toggleChartSeries,
    metrics,
    metricsReady,
    metricsError,
    streamState,
    chartTimeRange,
    chartCustomFrom,
    chartCustomTo,
    chartTimelineLoading,
    chartTimelineError,
    chartIsLive,
    dashboardLayout,
    compactLayout,
    gatewayMode,
    chartPeriodLabel,
    chartPeriodDetail,
    dnsChartAvailable,
    dnsChartSourceLabel,
    dnsChartEmptyMessage,
    setChartTimeRange,
    setDashboardLayout,
    setChartCustomFrom,
    setChartCustomTo,
    rxLabel,
    txLabel,
    rxCardLabel,
    txCardLabel,
    trafficRXLabel,
    trafficTXLabel,
    trafficLANRXLabel,
    trafficLANTXLabel,
    downloadValue,
    uploadValue,
    wanTrafficDetail,
    lanTrafficDetail,
    rxPpsLabel,
    txPpsLabel,
    lanRxPpsLabel,
    lanTxPpsLabel,
    wanLatencyLabel,
    wanLossLabel,
    hostActiveSocketsLabel,
    lanActiveHostsLabel,
    lanInterTrafficLabel,
    hostDropsLabel,
    hostPeakLabel,
    dnsBlockedLabel,
    dnsBlockedSublabel,
    idsAlertsLabel,
    idsAlertsSublabel,
    idsAlertHistory,
    idsAlertPage,
    idsAlertPages,
    idsAlertsLoading,
    idsAlertsLoaded,
    idsAlertsError,
    setIdsAlertPage,
    cpuPercent,
    cpuSummary,
    cpuColor,
    load1,
    load5,
    load15,
    load1Label,
    load5Label,
    load15Label,
    loadSummary,
    dnsCacheHits,
    dnsRecursive,
    dnsBlocked,
    dnsNXDomain,
    dnsTotalQueries,
    dnsHitRate,
    dnsHitRateLabel,
    dnsCacheHitsLabel,
    dnsRecursiveLabel,
    dnsBlockedCountLabel,
    dnsNXDomainLabel,
    temperaturePercent,
    temperatureLabel,
    temperatureDescription,
    temperatureColor,
    memoryPercent,
    memoryLabel,
    memoryTotalLabel,
    memoryColor,
    diskPercent,
    diskLabel,
    diskTotalLabel,
    diskColor,
    uptimeLabel,
    diskIOLabel,
    conntrackPercent,
    conntrackColor,
    conntrackPillClass,
    conntrackPercentLabel,
    conntrackActiveLabel,
    conntrackActiveCaption,
    conntrackMaxLabel,
    conntrackTCPLabel,
    conntrackUDPLabel,
    interfaceRows,
    visibleInterfaceRows,
    hiddenInterfaceCount,
    interfacesExpanded,
    interfaceCountLabel,
    toggleInterfacesExpanded,
    interfaceIP,
    gatewayLabel,
    dnsLabel,
    updates,
    updatesLoaded,
    updatesLoading,
    forcedUpdateCheck,
    updateCheckFailed,
    updatesError,
    updatesModalOpen,
    updatesTotalLabel,
    updatesSecurityLabel,
    updatesNormalLabel,
    updatesKernelLabel,
    updateCheckLabel,
    loadUpdates,
    openUpdatesModal,
    closeUpdatesModal,
  }
}
