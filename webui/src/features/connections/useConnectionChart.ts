import {
  computed,
  nextTick,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
  shallowRef,
  watch,
  type ComputedRef,
  type Ref,
} from 'vue'

import { useAppTheme } from '@/app/theme'
import { getChartTheme, type ChartTheme } from '@/shared/theme/chartTheme'

import type {
  Connection,
  ConnectionChartLegendItem,
  ConnectionTimelinePoint,
  ConnectionTimelineResponse,
} from './types'

type SeriesKey =
  | 'tcp'
  | 'udp'
  | 'icmp'
  | 'other_protocol'
  | 'inbound'
  | 'outbound'
  | 'other_direction'
  | 'service_https'
  | 'service_http'
  | 'service_dns'
  | 'service_ssh'
  | 'service_ntp'
  | 'service_quic'
  | 'service_icmp'
  | 'service_other'
  | 'established'
  | 'syn_sent'
  | 'syn_recv'
  | 'time_wait'
  | 'close_wait'
  | 'other_tcp_state'

type LineDimension = 'protocol' | 'direction'
type ConnectionChartSample = Record<SeriesKey, number>

type ChartColorKey = keyof Pick<
  ChartTheme,
  'primary' | 'secondary' | 'tertiary' | 'success' | 'warning' | 'danger' | 'pink' | 'neutral'
>
type ChartFillKey = keyof Pick<
  ChartTheme,
  'primaryFill' | 'secondaryFill' | 'tertiaryFill' | 'successFill' | 'warningFill' | 'dangerFill'
>

interface SeriesDefinition {
  key: SeriesKey
  label: string
  color: ChartColorKey
  background: ChartFillKey | ChartColorKey
}

interface ChartDataset {
  data: number[]
}

interface ChartInstance {
  data: {
    labels: Array<string | number>
    datasets: ChartDataset[]
  }
  setDatasetVisibility(index: number, visible: boolean): void
  toggleDataVisibility(index: number): void
  update(mode?: string): void
  destroy(): void
}

type ChartConstructor = new (
  target: HTMLCanvasElement,
  configuration: unknown,
) => ChartInstance

type ChartWindow = Window & {
  Chart?: ChartConstructor
}

const LIVE_POINTS = 480
const SCROLL_INTERVAL = 125
const BLUR_RADIUS = 7

const LINE_SERIES: Record<
  LineDimension,
  readonly SeriesDefinition[]
> = {
  protocol: [
    {
      key: 'tcp',
      label: 'TCP',
      color: 'primary',
      background: 'primaryFill',
    },
    {
      key: 'udp',
      label: 'UDP',
      color: 'secondary',
      background: 'secondaryFill',
    },
    {
      key: 'icmp',
      label: 'ICMP',
      color: 'tertiary',
      background: 'tertiaryFill',
    },
    {
      key: 'other_protocol',
      label: 'Outros',
      color: 'neutral',
      background: 'neutral',
    },
  ],
  direction: [
    {
      key: 'inbound',
      label: 'Entrada',
      color: 'primary',
      background: 'primaryFill',
    },
    {
      key: 'outbound',
      label: 'Saída',
      color: 'success',
      background: 'successFill',
    },
    {
      key: 'other_direction',
      label: 'Outras',
      color: 'tertiary',
      background: 'tertiaryFill',
    },
  ],
}

const SERVICE_SERIES: readonly SeriesDefinition[] = [
  {
    key: 'service_https',
    label: 'HTTPS/TLS',
    color: 'primary',
    background: 'primary',
  },
  {
    key: 'service_http',
    label: 'HTTP',
    color: 'warning',
    background: 'warning',
  },
  {
    key: 'service_dns',
    label: 'DNS/DoT',
    color: 'secondary',
    background: 'secondary',
  },
  {
    key: 'service_ssh',
    label: 'SSH/SFTP',
    color: 'success',
    background: 'success',
  },
  {
    key: 'service_ntp',
    label: 'NTP',
    color: 'secondary',
    background: 'secondary',
  },
  {
    key: 'service_quic',
    label: 'QUIC/HTTP3',
    color: 'pink',
    background: 'pink',
  },
  {
    key: 'service_icmp',
    label: 'ICMP',
    color: 'tertiary',
    background: 'tertiary',
  },
  {
    key: 'service_other',
    label: 'Outros',
    color: 'neutral',
    background: 'neutral',
  },
]

const LINE_KEYS = [
  ...LINE_SERIES.protocol.map((series) => series.key),
  ...LINE_SERIES.direction.map((series) => series.key),
] as readonly SeriesKey[]

const SERIES_KEYS = [
  ...LINE_KEYS,
  ...SERVICE_SERIES.map((series) => series.key),
  'established',
  'syn_sent',
  'syn_recv',
  'time_wait',
  'close_wait',
  'other_tcp_state',
] as readonly SeriesKey[]

function emptySample(): ConnectionChartSample {
  return {
    tcp: 0,
    udp: 0,
    icmp: 0,
    other_protocol: 0,
    inbound: 0,
    outbound: 0,
    other_direction: 0,
    service_https: 0,
    service_http: 0,
    service_dns: 0,
    service_ssh: 0,
    service_ntp: 0,
    service_quic: 0,
    service_icmp: 0,
    service_other: 0,
    established: 0,
    syn_sent: 0,
    syn_recv: 0,
    time_wait: 0,
    close_wait: 0,
    other_tcp_state: 0,
  }
}

function filled(value = 0): number[] {
  return Array.from({ length: LIVE_POINTS }, () => value)
}

function seriesBuffers(): Record<SeriesKey, number[]> {
  return Object.fromEntries(
    SERIES_KEYS.map((key) => [key, filled()]),
  ) as Record<SeriesKey, number[]>
}

function lerp(from: number, to: number, amount: number): number {
  return from + (to - from) * amount
}

function easeInOutQuad(value: number): number {
  return value < 0.5
    ? 2 * value * value
    : 1 - Math.pow(-2 * value + 2, 2) / 2
}

function applySymmetricBlur(source: number[], destination: number[]) {
  for (let index = 0; index < source.length; index++) {
    let sum = 0
    let count = 0
    for (
      let neighbor = index - BLUR_RADIUS;
      neighbor <= index + BLUR_RADIUS;
      neighbor++
    ) {
      if (neighbor >= 0 && neighbor < source.length) {
        sum += source[neighbor]
        count++
      }
    }
    destination[index] = count ? sum / count : 0
  }
}

function numberValue(value: unknown): number {
  const numeric = Number(value)
  return Number.isFinite(numeric) && numeric > 0 ? numeric : 0
}

function normalizeTimelinePoint(
  point: ConnectionTimelinePoint,
): ConnectionTimelinePoint {
  return {
    timestamp: point.timestamp || '',
    total: numberValue(point.total),
    tcp: numberValue(point.tcp),
    udp: numberValue(point.udp),
    icmp: numberValue(point.icmp),
    other_protocol: numberValue(point.other_protocol),
    inbound: numberValue(point.inbound),
    outbound: numberValue(point.outbound),
    other_direction: numberValue(point.other_direction),
    service_https: numberValue(point.service_https),
    service_http: numberValue(point.service_http),
    service_dns: numberValue(point.service_dns),
    service_ssh: numberValue(point.service_ssh),
    service_ntp: numberValue(point.service_ntp),
    service_quic: numberValue(point.service_quic),
    service_icmp: numberValue(point.service_icmp),
    service_other: numberValue(point.service_other),
    established: numberValue(point.established),
    syn_sent: numberValue(point.syn_sent),
    syn_recv: numberValue(point.syn_recv),
    time_wait: numberValue(point.time_wait),
    close_wait: numberValue(point.close_wait),
    other_tcp_state: numberValue(point.other_tcp_state),
  }
}

function serviceSeriesKey(connection: Connection): SeriesKey {
  const protocol = connection.protocol.toLowerCase()
  const port = connection.service_port.trim()
  if (protocol === 'icmp' || protocol === 'icmpv6') {
    return 'service_icmp'
  }
  if (protocol === 'udp' && port === '443') return 'service_quic'
  if (protocol === 'tcp' && (port === '443' || port === '8443')) {
    return 'service_https'
  }
  if (protocol === 'tcp' && (port === '80' || port === '8080')) {
    return 'service_http'
  }
  if (
    ((protocol === 'tcp' || protocol === 'udp') && port === '53') ||
    (protocol === 'tcp' && port === '853')
  ) {
    return 'service_dns'
  }
  if (protocol === 'tcp' && port === '22') return 'service_ssh'
  if (protocol === 'udp' && port === '123') return 'service_ntp'
  return 'service_other'
}

function sampleConnections(
  connections: readonly Connection[],
): ConnectionChartSample {
  const sample = emptySample()
  let total = 0
  let tcpStates = 0

  for (const connection of connections) {
    const weight =
      connection.record_type === 'firewall_event'
        ? Math.max(1, Math.round(connection.event_count))
        : 1
    total += weight
    const protocol = connection.protocol.toLowerCase()
    const direction = connection.direction.toLowerCase()
    const state = connection.state.toUpperCase()
    sample[serviceSeriesKey(connection)] += weight

    if (protocol === 'tcp') {
      sample.tcp += weight
      switch (state) {
        case 'ESTABLISHED':
          sample.established += weight
          tcpStates += weight
          break
        case 'SYN_SENT':
          sample.syn_sent += weight
          tcpStates += weight
          break
        case 'SYN_RECV':
          sample.syn_recv += weight
          tcpStates += weight
          break
        case 'TIME_WAIT':
          sample.time_wait += weight
          tcpStates += weight
          break
        case 'CLOSE_WAIT':
          sample.close_wait += weight
          tcpStates += weight
          break
      }
    } else if (protocol === 'udp') {
      sample.udp += weight
    } else if (protocol === 'icmp' || protocol === 'icmpv6') {
      sample.icmp += weight
    }

    if (direction.includes('inbound')) sample.inbound += weight
    else if (direction.includes('outbound')) sample.outbound += weight
    else sample.other_direction += weight
  }

  sample.other_protocol = total - sample.tcp - sample.udp - sample.icmp
  sample.other_tcp_state = sample.tcp - tcpStates
  return sample
}

function timelinePoint(
  timestamp: string,
  sample: ConnectionChartSample,
): ConnectionTimelinePoint {
  return {
    timestamp,
    total:
      sample.tcp + sample.udp + sample.icmp + sample.other_protocol,
    ...sample,
  }
}

export function timelineFromConnections(
  connections: readonly Connection[],
  from: string,
  to: string,
  bucketCount = 60,
): ConnectionTimelineResponse {
  const fromMilliseconds = new Date(from).getTime()
  const toMilliseconds = new Date(to).getTime()
  const validRange =
    Number.isFinite(fromMilliseconds) &&
    Number.isFinite(toMilliseconds) &&
    toMilliseconds > fromMilliseconds
  const safeBucketCount = Math.max(1, Math.trunc(bucketCount))
  const safeToMilliseconds = validRange ? toMilliseconds : Date.now()
  const safeFromMilliseconds = validRange
    ? fromMilliseconds
    : safeToMilliseconds - safeBucketCount * 1000
  const bucketMilliseconds =
    (safeToMilliseconds - safeFromMilliseconds) / safeBucketCount
  const buckets = Array.from(
    { length: safeBucketCount },
    () => [] as Connection[],
  )

  if (validRange) {
    for (const connection of connections) {
      const observedAt = new Date(
        connection.last_seen || connection.first_seen,
      ).getTime()
      if (
        !Number.isFinite(observedAt) ||
        observedAt < safeFromMilliseconds ||
        observedAt > safeToMilliseconds
      ) {
        continue
      }
      const index = Math.min(
        safeBucketCount - 1,
        Math.floor(
          (observedAt - safeFromMilliseconds) / bucketMilliseconds,
        ),
      )
      buckets[index].push(connection)
    }
  }

  return {
    from: new Date(safeFromMilliseconds).toISOString(),
    to: new Date(safeToMilliseconds).toISOString(),
    bucket_seconds: bucketMilliseconds / 1000,
    points: buckets.map((connectionsInBucket, index) =>
      timelinePoint(
        new Date(
          safeFromMilliseconds + index * bucketMilliseconds,
        ).toISOString(),
        sampleConnections(connectionsInBucket),
      ),
    ),
    top_connections: [],
  }
}

export function mergeConnectionTimelines(
  primary: ConnectionTimelineResponse,
  extra: ConnectionTimelineResponse,
): ConnectionTimelineResponse {
  return {
    ...primary,
    points: primary.points.map((point, index) => {
      const merged = normalizeTimelinePoint(point)
      const addition = extra.points[index]
        ? normalizeTimelinePoint(extra.points[index])
        : normalizeTimelinePoint({} as ConnectionTimelinePoint)
      merged.total += addition.total
      for (const key of SERIES_KEYS) merged[key] += addition[key]
      return merged
    }),
  }
}

function timelineSample(
  point: ConnectionTimelinePoint,
): ConnectionChartSample {
  return {
    tcp: point.tcp,
    udp: point.udp,
    icmp: point.icmp,
    other_protocol: point.other_protocol,
    inbound: point.inbound,
    outbound: point.outbound,
    other_direction: point.other_direction,
    service_https: point.service_https,
    service_http: point.service_http,
    service_dns: point.service_dns,
    service_ssh: point.service_ssh,
    service_ntp: point.service_ntp,
    service_quic: point.service_quic,
    service_icmp: point.service_icmp,
    service_other: point.service_other,
    established: point.established,
    syn_sent: point.syn_sent,
    syn_recv: point.syn_recv,
    time_wait: point.time_wait,
    close_wait: point.close_wait,
    other_tcp_state: point.other_tcp_state,
  }
}

function formatTimelineLabel(
  timestamp: string,
  rangeMilliseconds: number,
): string {
  const date = new Date(timestamp)
  if (Number.isNaN(date.getTime())) return ''
  if (rangeMilliseconds <= 24 * 60 * 60 * 1000) {
    return date.toLocaleTimeString('pt-BR', {
      hour: '2-digit',
      minute: '2-digit',
    })
  }
  if (rangeMilliseconds <= 7 * 24 * 60 * 60 * 1000) {
    return date.toLocaleString('pt-BR', {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
    })
  }
  return date.toLocaleDateString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
  })
}

function formatResolution(seconds: number): string {
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) {
    const minutes = seconds / 60
    return `${Number.isInteger(minutes) ? minutes : minutes.toFixed(1)}min`
  }
  if (seconds < 86400) {
    const hours = seconds / 3600
    return `${Number.isInteger(hours) ? hours : hours.toFixed(1)}h`
  }
  const days = seconds / 86400
  return `${Number.isInteger(days) ? days : days.toFixed(1)}d`
}

export function useConnectionChart(
  pageActive: Ref<boolean>,
  isLive: ComputedRef<boolean>,
  liveEnabled: Ref<boolean>,
) {
  const appTheme = useAppTheme()
  const chartTheme = computed(() => {
    // Re-evaluate computed CSS variables only after the atomic theme switch.
    appTheme.currentTheme.value
    return getChartTheme()
  })

  const protocolCanvas = ref<HTMLCanvasElement | null>(null)
  const directionCanvas = ref<HTMLCanvasElement | null>(null)
  const serviceCanvas = ref<HTMLCanvasElement | null>(null)
  const protocolChart = shallowRef<ChartInstance | null>(null)
  const directionChart = shallowRef<ChartInstance | null>(null)
  const serviceChart = shallowRef<ChartInstance | null>(null)
  const timeline = ref<ConnectionTimelineResponse>({
    from: '',
    to: '',
    bucket_seconds: 0,
    points: [],
    top_connections: [],
  })
  const latestLiveSample = ref<ConnectionChartSample>(emptySample())
  const lineVisibility = reactive<
    Record<LineDimension, Record<string, boolean>>
  >({
    protocol: {
      tcp: true,
      udp: true,
      icmp: true,
      other_protocol: true,
    },
    direction: {
      inbound: true,
      outbound: true,
      other_direction: true,
    },
  })
  const serviceVisibility = reactive<Record<string, boolean>>(
    Object.fromEntries(
      SERVICE_SERIES.map((series) => [series.key, true]),
    ),
  )

  const rawSeries = seriesBuffers()
  const smoothSeries = seriesBuffers()
  const previous = emptySample()
  const target = emptySample()

  let animationFrame: number | undefined
  let lastScroll = 0
  let lastSampleTime = performance.now()
  let liveInitialized = false
  let rebuildGeneration = 0

  const historicalTotals = computed(() => {
    const totals = emptySample()
    if (!isLive.value) {
      for (const point of timeline.value.points) {
        const sample = timelineSample(point)
        for (const key of SERIES_KEYS) totals[key] += sample[key]
      }
    }
    return totals
  })

  const currentTotals = computed(() =>
    isLive.value ? latestLiveSample.value : historicalTotals.value,
  )

  function legendFor(
    definitions: readonly SeriesDefinition[],
    dimension?: LineDimension,
  ): ConnectionChartLegendItem[] {
    return definitions.map((series) => ({
      key: series.key,
      label: series.label,
      color: chartTheme.value[series.color],
      value: Math.round(currentTotals.value[series.key]),
      visible: dimension
        ? lineVisibility[dimension][series.key] !== false
        : true,
    }))
  }

  const protocolLegend = computed(() =>
    legendFor(LINE_SERIES.protocol, 'protocol'),
  )
  const directionLegend = computed(() =>
    legendFor(LINE_SERIES.direction, 'direction'),
  )
  const serviceLegend = computed(() =>
    SERVICE_SERIES.map((series) => ({
      key: series.key,
      label: series.label,
      color: chartTheme.value[series.color],
      value: Math.round(currentTotals.value[series.key]),
      visible: serviceVisibility[series.key] !== false,
    })),
  )
  const protocolHasData = computed(() =>
    protocolLegend.value.some((item) => item.value > 0),
  )
  const directionHasData = computed(() =>
    directionLegend.value.some((item) => item.value > 0),
  )
  const serviceHasData = computed(() =>
    serviceLegend.value.some((item) => item.value > 0),
  )
  const serviceTotal = computed(() =>
    serviceLegend.value.reduce((total, item) => total + item.value, 0),
  )
  const tcpStateSummary = computed(() => {
    const values = currentTotals.value
    const opening = values.syn_sent + values.syn_recv
    const waiting = values.time_wait + values.close_wait
    const total =
      values.established + opening + waiting + values.other_tcp_state
    if (!total) return 'Estados TCP: sem dados'
    return `TCP: ${Math.round(values.established).toLocaleString('pt-BR')} estab. · ${Math.round(opening).toLocaleString('pt-BR')} abertura · ${Math.round(waiting).toLocaleString('pt-BR')} espera`
  })
  const tcpStateDetail = computed(() => {
    const values = currentTotals.value
    return [
      `ESTABLISHED: ${Math.round(values.established).toLocaleString('pt-BR')}`,
      `SYN_SENT: ${Math.round(values.syn_sent).toLocaleString('pt-BR')}`,
      `SYN_RECV: ${Math.round(values.syn_recv).toLocaleString('pt-BR')}`,
      `TIME_WAIT: ${Math.round(values.time_wait).toLocaleString('pt-BR')}`,
      `CLOSE_WAIT: ${Math.round(values.close_wait).toLocaleString('pt-BR')}`,
      `Outros: ${Math.round(values.other_tcp_state).toLocaleString('pt-BR')}`,
    ].join(' · ')
  })
  const chartResolutionLabel = computed(() => {
    if (isLive.value) return 'janela móvel de 60s'
    const points = timeline.value.points.length
    const resolution = formatResolution(
      numberValue(timeline.value.bucket_seconds),
    )
    return points && resolution !== '0s'
      ? `${points} intervalos · ${resolution} cada`
      : 'linha temporal histórica'
  })
  const shouldAnimate = computed(
    () => pageActive.value && isLive.value && liveEnabled.value,
  )

  function updateServiceChart() {
    if (!serviceChart.value) return
    serviceChart.value.data.datasets[0].data = serviceLegend.value.map(
      (item) => item.value,
    )
    serviceChart.value.update(isLive.value ? undefined : 'none')
  }

  function resetLive(connections: readonly Connection[]) {
    const sample = sampleConnections(connections)
    for (const key of SERIES_KEYS) {
      rawSeries[key].fill(sample[key])
      smoothSeries[key].fill(sample[key])
      previous[key] = sample[key]
      target[key] = sample[key]
    }
    latestLiveSample.value = { ...sample }
    lastSampleTime = performance.now()
    lastScroll = lastSampleTime
    liveInitialized = true
    if (isLive.value) {
      protocolChart.value?.update('none')
      directionChart.value?.update('none')
      updateServiceChart()
    }
  }

  function setLiveConnections(connections: readonly Connection[]) {
    const sample = sampleConnections(connections)
    if (!liveInitialized) {
      resetLive(connections)
      return
    }
    const now = performance.now()
    const rawAmount = Math.min((now - lastSampleTime) / 1000, 1)
    const amount = easeInOutQuad(rawAmount)
    for (const key of SERIES_KEYS) {
      previous[key] = lerp(previous[key], target[key], amount)
      target[key] = sample[key]
    }
    latestLiveSample.value = { ...sample }
    lastSampleTime = now
    updateServiceChart()
  }

  function setTimeline(response: ConnectionTimelineResponse) {
    timeline.value = {
      from: response.from || '',
      to: response.to || '',
      bucket_seconds: numberValue(response.bucket_seconds),
      points: Array.isArray(response.points)
        ? response.points.map(normalizeTimelinePoint)
        : [],
      top_connections: Array.isArray(response.top_connections)
        ? response.top_connections
        : [],
    }
    if (!isLive.value) void rebuildCharts()
  }

  function currentLabels(): Array<string | number> {
    if (isLive.value) {
      return Array.from({ length: LIVE_POINTS }, (_, index) => index)
    }
    const from = new Date(timeline.value.from).getTime()
    const to = new Date(timeline.value.to).getTime()
    const range = Number.isFinite(from) && Number.isFinite(to)
      ? Math.max(0, to - from)
      : 0
    return timeline.value.points.map((point) =>
      formatTimelineLabel(point.timestamp, range),
    )
  }

  function currentSeriesData(key: SeriesKey): number[] {
    if (isLive.value) return smoothSeries[key]
    return timeline.value.points.map(
      (point) => timelineSample(point)[key],
    )
  }

  function createLineChart(
    canvas: HTMLCanvasElement | null,
    dimension: LineDimension,
  ): ChartInstance | null {
    const Chart = (window as ChartWindow).Chart
    if (!Chart || !canvas) return null
    const live = isLive.value
    return new Chart(canvas, {
      type: 'line',
      data: {
        labels: currentLabels(),
        datasets: LINE_SERIES[dimension].map((series) => ({
          label: series.label,
          data: currentSeriesData(series.key),
          borderColor: chartTheme.value[series.color],
          backgroundColor: chartTheme.value[series.background],
          borderWidth: 1.4,
          pointRadius: 0,
          pointHoverRadius: 3,
          pointHitRadius: 14,
          fill: true,
          hidden: lineVisibility[dimension][series.key] === false,
          tension: 0.38,
          cubicInterpolationMode: 'monotone',
          spanGaps: true,
        })),
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: live
          ? false
          : { duration: 320, easing: 'easeOutQuart' },
        interaction: {
          intersect: false,
          mode: 'index',
          axis: 'x',
        },
        normalized: true,
        layout: {
          padding: { top: 3, right: 2, bottom: 0, left: 0 },
        },
        scales: {
          x: {
            display: !live,
            grid: { display: false },
            border: { display: false },
            ticks: {
              color: chartTheme.value.tick,
              font: { size: 8, family: 'JetBrains Mono' },
              maxTicksLimit: 4,
              autoSkip: true,
              maxRotation: 0,
            },
          },
          y: {
            display: true,
            beginAtZero: true,
            suggestedMax: 1,
            grid: { color: chartTheme.value.grid },
            border: { display: false },
            ticks: {
              color: chartTheme.value.tick,
              precision: 0,
              maxTicksLimit: 4,
              font: { size: 8, family: 'JetBrains Mono' },
              callback: (value: unknown) => {
                const numeric = Number(value)
                return Number.isInteger(numeric)
                  ? numeric.toLocaleString('pt-BR')
                  : ''
              },
            },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            enabled: true,
            intersect: false,
            mode: 'index',
            position: 'nearest',
            backgroundColor: chartTheme.value.tooltip,
            borderColor: chartTheme.value.tooltipLine,
            borderWidth: 1,
            titleColor: chartTheme.value.tooltipTitle,
            bodyColor: chartTheme.value.tooltipBody,
            padding: 9,
            displayColors: true,
            usePointStyle: true,
            boxWidth: 7,
            boxHeight: 7,
            boxPadding: 5,
            callbacks: {
              labelPointStyle: () => ({
                pointStyle: 'circle',
                rotation: 0,
              }),
              title: (items: Array<{ label?: string }>) =>
                live
                  ? 'Amostra ao vivo'
                  : items[0]?.label || 'Período selecionado',
              label: (context: {
                dataset: { label?: string }
                parsed: { y?: number }
              }) => {
                const value = Math.round(Number(context.parsed.y || 0))
                return `${context.dataset.label || 'Série'}: ${value.toLocaleString('pt-BR')}`
              },
            },
          },
        },
      },
    })
  }

  function toggleLineSeries(dimension: LineDimension, key: string) {
    const index = LINE_SERIES[dimension].findIndex(
      (series) => series.key === key,
    )
    if (index < 0) return
    const visible = lineVisibility[dimension][key] !== false
    const nextVisible = !visible
    lineVisibility[dimension][key] = nextVisible
    const chart =
      dimension === 'protocol'
        ? protocolChart.value
        : directionChart.value
    chart?.setDatasetVisibility(index, nextVisible)
    chart?.update('none')
  }

  function toggleServiceSeries(key: string) {
    const index = SERVICE_SERIES.findIndex((series) => series.key === key)
    if (index < 0) return
    serviceVisibility[key] = serviceVisibility[key] === false
    serviceChart.value?.toggleDataVisibility(index)
    serviceChart.value?.update('none')
  }

  function createServiceChart(): ChartInstance | null {
    const Chart = (window as ChartWindow).Chart
    if (!Chart || !serviceCanvas.value) return null
    const canvas = serviceCanvas.value

    // The center total overlay is shown at rest and hidden only while the pointer
    // is over an actual slice (detected by Chart.js onHover / onLeave). A plain
    // CSS :hover on the wrapper would hide it even when the cursor sits in the
    // empty donut hole or between slices — causing the "number never comes back"
    // bug. Using Chart.js events we can toggle a precise class instead.
    function setSliceActive(active: boolean) {
      canvas.classList.toggle('has-active-slice', active)
    }

    const chart = new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels: SERVICE_SERIES.map((series) => series.label),
        datasets: [
          {
            data: serviceLegend.value.map((item) => item.value),
            backgroundColor: SERVICE_SERIES.map(
              (series) => chartTheme.value[series.background],
            ),
            borderWidth: 0,
            // spacing: 0 — slices must be flush; gap > 0 causes visible seams
            spacing: 0,
            hoverOffset: 5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '68%',
        animation: { duration: 280, easing: 'easeOutQuart' },
        onHover: (_event: unknown, elements: unknown[]) => {
          setSliceActive(elements.length > 0)
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: chartTheme.value.tooltip,
            borderColor: chartTheme.value.tooltipLine,
            borderWidth: 1,
            titleColor: chartTheme.value.tooltipTitle,
            bodyColor: chartTheme.value.tooltipBody,
            padding: 9,
            displayColors: true,
            usePointStyle: true,
            boxWidth: 7,
            boxHeight: 7,
            boxPadding: 5,
            callbacks: {
              labelPointStyle: () => ({
                pointStyle: 'circle',
                rotation: 0,
              }),
              label: (context: {
                label?: string
                parsed?: number
              }) => {
                const value = Math.round(Number(context.parsed || 0))
                return `${context.label || 'Serviço'}: ${value.toLocaleString('pt-BR')}`
              },
            },
          },
        },
      },
    })

    // Remove the active-slice class if the pointer leaves the canvas entirely
    canvas.addEventListener('mouseleave', () => setSliceActive(false))

    SERVICE_SERIES.forEach((series, index) => {
      if (serviceVisibility[series.key] === false) {
        chart.toggleDataVisibility(index)
      }
    })
    chart.update('none')
    return chart
  }

  function destroyCharts() {
    protocolChart.value?.destroy()
    directionChart.value?.destroy()
    serviceChart.value?.destroy()
    protocolChart.value = null
    directionChart.value = null
    serviceChart.value = null
  }

  async function rebuildCharts() {
    const generation = ++rebuildGeneration
    await nextTick()
    if (generation !== rebuildGeneration) return
    destroyCharts()
    if (!pageActive.value) return
    if (isLive.value) {
      for (const key of LINE_KEYS) {
        applySymmetricBlur(rawSeries[key], smoothSeries[key])
      }
    }
    protocolChart.value = createLineChart(
      protocolCanvas.value,
      'protocol',
    )
    directionChart.value = createLineChart(
      directionCanvas.value,
      'direction',
    )
    serviceChart.value = createServiceChart()
  }

  function renderFrame(now: number) {
    if (!shouldAnimate.value) {
      animationFrame = undefined
      return
    }
    if (now - lastScroll >= SCROLL_INTERVAL) {
      const rawAmount = Math.min((now - lastSampleTime) / 1000, 1)
      const amount = easeInOutQuad(rawAmount)
      for (const key of LINE_KEYS) {
        rawSeries[key].shift()
        rawSeries[key].push(lerp(previous[key], target[key], amount))
        applySymmetricBlur(rawSeries[key], smoothSeries[key])
      }
      protocolChart.value?.update('none')
      directionChart.value?.update('none')
      lastScroll = now
    }
    animationFrame = window.requestAnimationFrame(renderFrame)
  }

  async function startRendering() {
    if (animationFrame !== undefined || !shouldAnimate.value) return
    if (!protocolChart.value || !directionChart.value) {
      await rebuildCharts()
    }
    lastScroll = performance.now()
    animationFrame = window.requestAnimationFrame(renderFrame)
  }

  function stopRendering() {
    if (animationFrame !== undefined) {
      window.cancelAnimationFrame(animationFrame)
      animationFrame = undefined
    }
  }

  watch(isLive, () => {
    void rebuildCharts()
  })
  watch(appTheme.currentTheme, () => {
    if (pageActive.value) void rebuildCharts()
  })
  watch(pageActive, (active) => {
    if (active) void rebuildCharts()
    else {
      stopRendering()
      destroyCharts()
    }
  })
  watch(shouldAnimate, (active) => {
    if (active) void startRendering()
    else stopRendering()
  })

  onMounted(() => {
    if (pageActive.value) void rebuildCharts()
    if (shouldAnimate.value) void startRendering()
  })

  onBeforeUnmount(() => {
    stopRendering()
    destroyCharts()
  })

  return {
    protocolCanvas,
    directionCanvas,
    serviceCanvas,
    protocolLegend,
    directionLegend,
    serviceLegend,
    protocolHasData,
    directionHasData,
    serviceHasData,
    serviceTotal,
    tcpStateSummary,
    tcpStateDetail,
    chartResolutionLabel,
    toggleLineSeries,
    toggleServiceSeries,
    resetLive,
    setLiveConnections,
    setTimeline,
  }
}
