import {
  nextTick,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
  shallowRef,
  watch,
  type Ref,
} from 'vue'
import { animate, useReducedMotion } from 'motion-v'

import { useAppTheme } from '@/app/theme'
import { getChartTheme } from '@/shared/theme/chartTheme'

import type {
  ChartSample,
  DashboardDNSPolicy,
  DashboardTimelinePoint,
  DashboardTimelineResponse,
  SmoothedGauges,
} from './types'

interface LiveChartPoint {
  x: number
  y: number
}

interface ChartDataset {
  label?: string
  data: Array<number | LiveChartPoint>
}

interface ChartInstance {
  canvas?: HTMLCanvasElement
  width?: number
  height?: number
  data: {
    labels: Array<number | string>
    datasets: ChartDataset[]
  }
  options: {
    scales?: {
      x?: {
        min?: number
        max?: number
      }
    }
  }
  setDatasetVisibility(index: number, visible: boolean): void
  toggleDataVisibility(index: number): void
  update(mode?: string): void
  destroy(): void
}

type ChartConstructor = new (
  target: HTMLCanvasElement | CanvasRenderingContext2D,
  configuration: unknown,
) => ChartInstance

type ChartWindow = Window & {
  Chart?: ChartConstructor
}

type DashboardChartGroup = 'load' | 'io' | 'traffic' | 'block' | 'dns'

const LIVE_WINDOW_MS = 60_000
const LIVE_PRESENTATION_DELAY_MS = 2_000
const LIVE_FRAME_RATE = 30
const LIVE_FRAME_INTERVAL_MS = 1000 / LIVE_FRAME_RATE
const LIVE_RETENTION_MS = LIVE_WINDOW_MS + LIVE_PRESENTATION_DELAY_MS + 10_000
const DEFAULT_SAMPLE_INTERVAL_MS = 2000
const SAMPLE_INTERVAL_ALPHA = 0.2
const MIN_SAMPLE_INTERVAL_MS = 750
const MAX_SAMPLE_INTERVAL_MS = 4000


interface LineChartAxisOptions {
  maximum?: number
  integerTicks?: boolean
  grace?: string | number
  suggestedMax?: number
}

interface MotionPlaybackControl {
  stop(): void
}

interface RevealChart extends ChartInstance {
  chartArea?: {
    left: number
    right: number
    top: number
    bottom: number
  }
  ctx?: CanvasRenderingContext2D
}

const emptySample = (): ChartSample => ({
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

function lerp(from: number, to: number, amount: number): number {
  return from + (to - from) * amount
}

function livePoint(x: number, y: number): LiveChartPoint {
  return { x, y }
}

function trimLiveSeries(series: LiveChartPoint[], cutoff: number) {
  let remove = 0
  while (remove < series.length - 2 && series[remove + 1].x < cutoff) {
    remove++
  }
  if (remove > 0) series.splice(0, remove)
}

function dynamicYAxisTickLabel(value: number): string {
  if (value === 0) return '0'
  if (value < 0.001) return `${(value * 1024 * 1024).toFixed(0)} B/s`
  if (value < 1) {
    const kilobytes = value * 1024
    return `${(kilobytes >= 100
      ? kilobytes.toFixed(0)
      : kilobytes.toFixed(1))} KB/s`
  }
  return `${value.toFixed(1)} MB/s`
}

function dynamicYAxisTick(
  rawValue: unknown,
  index: number,
  ticks: Array<{ value: unknown }>,
): string {
  const value = Number(rawValue)
  if (value === 0) return '0'
  if (index > 0) {
    const previous = Number(ticks[index - 1]?.value)
    if (
      dynamicYAxisTickLabel(previous) === dynamicYAxisTickLabel(value)
    ) {
      return ''
    }
  }
  return dynamicYAxisTickLabel(value)
}

function countYAxisTick(value: unknown): string {
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return ''
  return Math.max(0, Math.round(numeric)).toLocaleString('pt-BR')
}

function timelineTimestamp(value: string, full = false): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Intervalo'
  return new Intl.DateTimeFormat('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    ...(full ? { year: 'numeric' as const } : {}),
    hour: '2-digit',
    minute: '2-digit',
    ...(full ? { second: '2-digit' as const } : {}),
  }).format(date)
}

// peakOr returns the peak field value when it is present and non-zero,
// otherwise falls back to the average field value. This lets the chart use
// the accurate instantaneous peak captured by the backend's 2-second
// accumulator while remaining compatible with older rows that have no peak.
function peakOr(
  point: DashboardTimelinePoint,
  peakField: keyof DashboardTimelinePoint,
  avgField: keyof DashboardTimelinePoint,
): number {
  const peak = point[peakField] as number | undefined
  return peak != null && peak > 0 ? peak : (point[avgField] as number)
}

function historicalSeries(
  points: readonly DashboardTimelinePoint[],
  select: (point: DashboardTimelinePoint) => number,
  available: (point: DashboardTimelinePoint) => boolean = () => true,
): number[] {
  return points.map((point) =>
    point.samples > 0 && available(point)
      ? select(point)
      : Number.NaN,
  )
}


// peakBandDataset builds the burst-band dataset that fills the area between
// the average series (the previous dataset, fill: '-1') and the peak. In live
// mode the band is empty — 2-second resolution already captures spikes. In
// historical mode, when peak > avg the shaded band makes the burst visible at
// a glance without hiding the sustained load context.
function peakBandDataset(
  isLive: boolean,
  points: readonly DashboardTimelinePoint[],
  peakField: keyof DashboardTimelinePoint,
  avgField: keyof DashboardTimelinePoint,
  borderColor: string,
  backgroundColor: string,
  available: (p: DashboardTimelinePoint) => boolean = () => true,
  label = '',
): object | null {
  // In live mode do NOT include the burst-band dataset at all. An empty
  // dataset with fill:'-1' can confuse the Chart.js Filler Plugin and
  // suppress the fill of the adjacent avg dataset. Live data at 2-second
  // resolution already captures spikes; the band is only useful historically.
  if (isLive) return null
  return {
    label,
    data: historicalSeries(points, (p) => peakOr(p, peakField, avgField), available),
    borderColor: 'transparent',
    borderWidth: 0,
    pointRadius: 0,
    fill: '-1',           // fills between this dataset and the previous (avg)
    backgroundColor,
    cubicInterpolationMode: 'monotone' as const,
  }
}

export function useDashboardCharts(
  pageActive: Ref<boolean>,
  sample: Ref<ChartSample>,
  isLive: Ref<boolean>,
  timeline: Ref<DashboardTimelineResponse>,
  gatewayMode: Ref<boolean>,
  compactLayout: Ref<boolean>,
  dnsPolicy?: Ref<DashboardDNSPolicy>,
) {
  const appTheme = useAppTheme()
  const reducedMotion = useReducedMotion()
  let chartTheme = getChartTheme()
  const cpuCanvas = ref<HTMLCanvasElement | null>(null)
  const ioCanvas = ref<HTMLCanvasElement | null>(null)
  const loadCanvas = ref<HTMLCanvasElement | null>(null)
  const trafficCanvas = ref<HTMLCanvasElement | null>(null)
  const wanTrafficCanvas = ref<HTMLCanvasElement | null>(null)
  const lanTrafficCanvas = ref<HTMLCanvasElement | null>(null)
  const blockCanvas = ref<HTMLCanvasElement | null>(null)
  const dnsDonutCanvas = ref<HTMLCanvasElement | null>(null)

  const smoothed = reactive<SmoothedGauges>({
    rx: 0,
    tx: 0,
    lanRx: 0,
    lanTx: 0,
    diskRead: 0,
    diskWrite: 0,
  })

  const cpuChart = shallowRef<ChartInstance | null>(null)
  const ioChart = shallowRef<ChartInstance | null>(null)
  const loadChart = shallowRef<ChartInstance | null>(null)
  const trafficChart = shallowRef<ChartInstance | null>(null)
  const wanTrafficChart = shallowRef<ChartInstance | null>(null)
  const lanTrafficChart = shallowRef<ChartInstance | null>(null)
  const blockChart = shallowRef<ChartInstance | null>(null)
  const dnsDonutChart = shallowRef<ChartInstance | null>(null)
  const chartSeriesVisibility = reactive<Record<DashboardChartGroup, boolean[]>>({
    load: [true, true, true],
    io: [true, true],
    traffic: [true, true, true, true],
    block: [true, true],
    dns: [true, true, true, true],
  })

  const cpuData: LiveChartPoint[] = []
  const rxData: LiveChartPoint[] = []
  const txData: LiveChartPoint[] = []
  const lanRXData: LiveChartPoint[] = []
  const lanTXData: LiveChartPoint[] = []
  const diskReadData: LiveChartPoint[] = []
  const diskWriteData: LiveChartPoint[] = []
  const blockedData: LiveChartPoint[] = []
  const allowedData: LiveChartPoint[] = []
  const load1Data: LiveChartPoint[] = []
  const load5Data: LiveChartPoint[] = []
  const load15Data: LiveChartPoint[] = []


  const latestSample = emptySample()
  let animationFrame: number | undefined
  let lastLiveFrame = 0
  let lastLiveTimestamp = 0
  let lastSampleTime = performance.now()
  let observedSampleIntervalMs = DEFAULT_SAMPLE_INTERVAL_MS
  let rebuildGeneration = 0
  let revealSequence = 0
  const sampleAnimations = new Map<string, MotionPlaybackControl>()
  const revealAnimations = new Set<MotionPlaybackControl>()
  const revealProgress = new WeakMap<object, number>()


  const chartRevealPlugin = {
    id: 'secentralMotionReveal',
    beforeDatasetsDraw(chart: RevealChart) {
      const progress = revealProgress.get(chart) ?? 0
      const area = chart.chartArea
      const context = chart.ctx
      if (!area || !context || progress >= 0.999) return
      context.save()
      context.beginPath()
      context.rect(
        area.left,
        area.top,
        Math.max(0, area.right - area.left) * progress,
        Math.max(0, area.bottom - area.top),
      )
      context.clip()
    },
    afterDatasetsDraw(chart: RevealChart) {
      const progress = revealProgress.get(chart) ?? 0
      if (progress < 0.999) chart.ctx?.restore()
    },
  }

  function revealChart(chart: ChartInstance, delay = 0) {
    revealProgress.set(chart, reducedMotion.value ? 1 : 0)
    if (reducedMotion.value) {
      chart.update('none')
      return
    }
    const playback = animate(0, 1, {
      duration: 0.65,
      delay,
      ease: [0.22, 1, 0.36, 1],
      onUpdate: (latest) => {
        revealProgress.set(chart, latest)
        chart.update('none')
      },
      onComplete: () => {
        revealProgress.set(chart, 1)
        revealAnimations.delete(playback)
      },
    })
    revealAnimations.add(playback)
  }

  function lineLabels(): Array<number | string> {
    return isLive.value
      ? []
      : timeline.value.points.map((point) => point.timestamp)
  }

  function currentSeries(
    live: LiveChartPoint[],
    select: (point: DashboardTimelinePoint) => number,
    available?: (point: DashboardTimelinePoint) => boolean,
  ): Array<number | LiveChartPoint> {
    return isLive.value
      ? live
      : historicalSeries(timeline.value.points, select, available)
  }

  function liveXScale(now = Date.now()) {
    const maximum = now - LIVE_PRESENTATION_DELAY_MS
    return {
      type: 'linear',
      display: false,
      min: maximum - LIVE_WINDOW_MS,
      max: maximum,
      offset: false,
      grid: {
        display: false,
        drawTicks: false,
        drawOnChartArea: false,
      },
      ticks: { display: false, padding: 0 },
      border: { display: false },
      afterFit: (scale: { height: number }) => {
        scale.height = 0
      },
    }
  }

  function historicalXScale(labels: Array<number | string>) {
    return {
      display: true,
      ticks: {
        color: chartTheme.tick,
        font: { size: 9 },
        maxTicksLimit: 6,
        autoSkip: true,
        maxRotation: 0,
        callback: (_value: unknown, index: number) =>
          timelineTimestamp(String(labels[index] || '')),
      },
      grid: { display: false },
      border: { display: false },
    }
  }

  function createLineChart(
    canvas: HTMLCanvasElement,
    group: DashboardChartGroup,
    datasets: (object | null)[],
    tickCallback: (...args: unknown[]) => unknown,
    maxTicksLimit: number,
    tooltipValue: (value: number) => string,
    visibilityOffset = 0,
    axisOptions: LineChartAxisOptions = {},
  ): ChartInstance | null {
    const Chart = (window as ChartWindow).Chart
    if (!Chart) return null
    const labels = lineLabels()
    // Filter out null entries — peakBandDataset returns null in live mode so
    // empty burst-band datasets never reach Chart.js.
    const validDatasets = datasets.filter((d): d is object => d !== null)

    const chart = new Chart(canvas, {
      type: 'line',
      plugins: [chartRevealPlugin],
      data: {
        labels,
        datasets: validDatasets,
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        normalized: true,
        spanGaps: !isLive.value,
        animation: false,
        layout: {
          autoPadding: false,
          padding: { top: 2, bottom: 0, left: 0, right: 0 },
        },
        interaction: {
          intersect: false,
          mode: 'index',
          axis: 'x',
        },
        elements: {
          line: {
            cubicInterpolationMode: 'monotone',
            capBezierPoints: true,
            borderCapStyle: 'round',
            borderJoinStyle: 'round',
          },
          point: {
            hitRadius: 14,
            hoverRadius: 3,
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            enabled: true,
            intersect: false,
            mode: 'index',
            position: 'nearest',
            backgroundColor: chartTheme.tooltip,
            borderColor: chartTheme.tooltipLine,
            borderWidth: 1,
            titleColor: chartTheme.tooltipTitle,
            bodyColor: chartTheme.tooltipBody,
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
              title: (items: Array<{ dataIndex?: number }>) => {
                if (isLive.value) return 'Amostra ao vivo'
                const index = Number(items[0]?.dataIndex || 0)
                return timelineTimestamp(
                  String(labels[index] || ''),
                  true,
                )
              },
              label: (context: {
                dataset: { label?: string }
                parsed: { y?: number }
                datasetIndex: number
                dataIndex: number
                chart: { data: { datasets: Array<{ data: unknown[] }> } }
              }) => {
                const { datasetIndex, dataIndex } = context
                // For interleaved groups (traffic, io) every odd dataset is a
                // burst-band and should NOT appear as a separate tooltip entry.
                if ((group === 'traffic' || group === 'io') && datasetIndex % 2 === 1) {
                  return null as unknown as string
                }
                const value = Number(context.parsed.y || 0)
                const baseLabel = `${context.dataset.label || 'Série'}: ${tooltipValue(value)}`
                // For avg datasets in interleaved groups, look up the peak value
                // from the next (burst-band) dataset and append when meaningful.
                if (group === 'traffic' || group === 'io') {
                  const peakDataset = context.chart.data.datasets[datasetIndex + 1]
                  const peakRaw = peakDataset?.data[dataIndex]
                  const peakY = peakRaw && typeof peakRaw === 'object' && 'y' in peakRaw
                    ? Number((peakRaw as { y: number }).y)
                    : Number(peakRaw ?? 0)
                  if (peakY > value * 1.05 && peakY > 0) {
                    return `${baseLabel} (pico: ${tooltipValue(peakY)})`
                  }
                }
                return baseLabel
              },
            },
          },
        },
        scales: {
          x: isLive.value
            ? liveXScale()
            : historicalXScale(labels),
          y: {
            display: true,
            min: 0,
            ...(axisOptions.maximum !== undefined
              ? { max: axisOptions.maximum }
              : {}),
            ...(axisOptions.grace !== undefined
              ? { grace: axisOptions.grace }
              : {}),
            ...(axisOptions.suggestedMax !== undefined
              ? { suggestedMax: axisOptions.suggestedMax }
              : {}),
            ticks: {
              color: chartTheme.tick,
              font: { size: 10 },
              maxTicksLimit,
              callback: tickCallback,
              ...(axisOptions.integerTicks
                ? { stepSize: 1, precision: 0 }
                : {}),
            },
            grid: { color: chartTheme.grid },
            border: { display: false },
          },
        },
      },
    })
    validDatasets.forEach((_dataset, index) => {
      // Interleaved layout [avg₀, burst₀, avg₁, burst₁, …] only applies in
      // historical mode when burst-band datasets are present. In live mode the
      // nulls were filtered out, so validDatasets contains only avg datasets —
      // a straight 1-to-1 visibility mapping is correct.
      const hasNulls = validDatasets.length < datasets.length
      const useInterleaved = !hasNulls && (group === 'traffic' || group === 'io')
      const visIndex = useInterleaved
        ? Math.floor(index / 2) + visibilityOffset
        : index + visibilityOffset
      chart.setDatasetVisibility(
        index,
        chartSeriesVisibility[group][visIndex] ?? true,
      )
    })
    chart.update('none')
    revealChart(chart, Math.min(revealSequence++ * 0.04, 0.16))
    return chart
  }

  function initializeCharts() {
    const Chart = (window as ChartWindow).Chart
    if (!Chart) return
    revealSequence = 0
    const points = timeline.value.points

    if (!trafficChart.value && trafficCanvas.value) {
      // Datasets intercalados: [avg₀, burst₀, avg₁, burst₁, …]
      // avg  → fill:'origin'  (área escura: carga sustentada)
      // burst → fill:'-1'     (área clara: zona de pico acima da média)
      const trafficDatasets: (object | null)[] = [
        {
          label: gatewayMode.value ? 'WAN entrada' : 'Download',
          data: currentSeries(rxData, (point) => point.rx_mbps),
          borderColor: chartTheme.primary,
          borderWidth: 1.5,
          pointRadius: isLive.value ? 0 : 1.75,
          fill: 'origin',
          backgroundColor: chartTheme.primaryFill,
          cubicInterpolationMode: 'monotone',
        },
         peakBandDataset(
          isLive.value, points,
          'rx_mbps_peak', 'rx_mbps',
          chartTheme.primary, chartTheme.primaryBurstFill,
          () => true,
          gatewayMode.value ? 'WAN entrada (pico)' : 'Download (pico)',
        ),
        {
          label: gatewayMode.value ? 'WAN saída' : 'Upload',
          data: currentSeries(txData, (point) => point.tx_mbps),
          borderColor: chartTheme.secondary,
          borderWidth: 1.5,
          pointRadius: isLive.value ? 0 : 1.75,
          fill: 'origin',
          backgroundColor: chartTheme.secondaryFill,
          cubicInterpolationMode: 'monotone',
        },
        peakBandDataset(
          isLive.value, points,
          'tx_mbps_peak', 'tx_mbps',
          chartTheme.secondary, chartTheme.secondaryBurstFill,
          () => true,
          gatewayMode.value ? 'WAN saída (pico)' : 'Upload (pico)',
        ),
      ]
      if (gatewayMode.value) {
        const lanAvailable = (point: DashboardTimelinePoint) =>
          point.lan_traffic_available_samples > 0
        trafficDatasets.push(
          {
            label: 'LAN entrada',
            data: currentSeries(
              lanRXData,
              (point) => point.lan_rx_mbps,
              lanAvailable,
            ),
            borderColor: chartTheme.tertiary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: false,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'lan_rx_mbps_peak', 'lan_rx_mbps',
            chartTheme.tertiary, chartTheme.tertiaryBurstFill,
            lanAvailable,
            'LAN entrada (pico)',
          ),
          {
            label: 'LAN saída',
            data: currentSeries(
              lanTXData,
              (point) => point.lan_tx_mbps,
              lanAvailable,
            ),
            borderColor: chartTheme.warning,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: false,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'lan_tx_mbps_peak', 'lan_tx_mbps',
            chartTheme.warning, chartTheme.warningBurstFill,
            lanAvailable,
            'LAN saída (pico)',
          ),
        )
      }
      trafficChart.value = createLineChart(
        trafficCanvas.value,
        'traffic',
        trafficDatasets,
        dynamicYAxisTick as (...args: unknown[]) => unknown,
        5,
        dynamicYAxisTickLabel,
        0,
      )
    }

    if (!wanTrafficChart.value && wanTrafficCanvas.value) {
      wanTrafficChart.value = createLineChart(
        wanTrafficCanvas.value,
        'traffic',
        [
          {
            label: 'WAN entrada',
            data: currentSeries(rxData, (point) => point.rx_mbps),
            borderColor: chartTheme.primary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: 'origin',
            backgroundColor: chartTheme.primaryFill,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'rx_mbps_peak', 'rx_mbps',
            chartTheme.primary, chartTheme.primaryBurstFill,
            () => true,
            'WAN entrada (pico)',
          ),
          {
            label: 'WAN saída',
            data: currentSeries(txData, (point) => point.tx_mbps),
            borderColor: chartTheme.secondary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: 'origin',
            backgroundColor: chartTheme.secondaryFill,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'tx_mbps_peak', 'tx_mbps',
            chartTheme.secondary, chartTheme.secondaryBurstFill,
            () => true,
            'WAN saída (pico)',
          ),
        ],
        dynamicYAxisTick as (...args: unknown[]) => unknown,
        4,
        dynamicYAxisTickLabel,
        0,
      )
    }

    if (!lanTrafficChart.value && lanTrafficCanvas.value) {
      const lanAvail = (point: DashboardTimelinePoint) =>
        point.lan_traffic_available_samples > 0
      lanTrafficChart.value = createLineChart(
        lanTrafficCanvas.value,
        'traffic',
        [
          {
            label: 'LAN entrada',
            data: currentSeries(lanRXData, (point) => point.lan_rx_mbps, lanAvail),
            borderColor: chartTheme.tertiary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: 'origin',
            backgroundColor: chartTheme.tertiaryFill,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'lan_rx_mbps_peak', 'lan_rx_mbps',
            chartTheme.tertiary, chartTheme.tertiaryBurstFill,
            lanAvail,
            'LAN entrada (pico)',
          ),
          {
            label: 'LAN saída',
            data: currentSeries(lanTXData, (point) => point.lan_tx_mbps, lanAvail),
            borderColor: chartTheme.warning,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: 'origin',
            backgroundColor: chartTheme.warningFill,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'lan_tx_mbps_peak', 'lan_tx_mbps',
            chartTheme.warning, chartTheme.warningBurstFill,
            lanAvail,
            'LAN saída (pico)',
          ),
        ],
        dynamicYAxisTick as (...args: unknown[]) => unknown,
        4,
        dynamicYAxisTickLabel,
        2,
      )
    }

    if (!blockChart.value && blockCanvas.value) {
      blockChart.value = createLineChart(
        blockCanvas.value,
        'block',
        [
          {
            label: 'Bloqueados',
            data: currentSeries(
              blockedData,
              (point) => point.dns_blocked,
              (point) => point.dns_available_samples > 0,
            ),
            borderColor: chartTheme.danger,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: true,
            backgroundColor: chartTheme.dangerFill,
            cubicInterpolationMode: 'monotone',
          },
          {
            label: 'Permitidos',
            data: currentSeries(
              allowedData,
              (point) => point.dns_allowed,
              (point) => point.dns_available_samples > 0,
            ),
            borderColor: chartTheme.success,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: true,
            backgroundColor: chartTheme.successFill,
            cubicInterpolationMode: 'monotone',
          },
        ],
        countYAxisTick as (...args: unknown[]) => unknown,
        4,
        (value) =>
          `${Math.max(0, Math.round(value)).toLocaleString('pt-BR')} consultas`,
        0,
        { integerTicks: true, grace: '22%', suggestedMax: 2 },
      )
    }

    if (!ioChart.value && ioCanvas.value) {
      ioChart.value = createLineChart(
        ioCanvas.value,
        'io',
        [
          {
            label: 'Leitura',
            data: currentSeries(diskReadData, (point) => point.disk_read_mbps),
            borderColor: chartTheme.primary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: 'origin',
            backgroundColor: chartTheme.primaryFill,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'disk_read_mbps_peak', 'disk_read_mbps',
            chartTheme.primary, chartTheme.primaryBurstFill,
            () => true,
            'Leitura (pico)',
          ),
          {
            label: 'Escrita',
            data: currentSeries(diskWriteData, (point) => point.disk_write_mbps),
            borderColor: chartTheme.warning,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: 'origin',
            backgroundColor: chartTheme.warningFill,
            cubicInterpolationMode: 'monotone',
          },
          peakBandDataset(
            isLive.value, points,
            'disk_write_mbps_peak', 'disk_write_mbps',
            chartTheme.warning, chartTheme.warningBurstFill,
            () => true,
            'Escrita (pico)',
          ),
        ],
        dynamicYAxisTick as (...args: unknown[]) => unknown,
        5,
        dynamicYAxisTickLabel,
        0,
      )
    }

    if (!cpuChart.value && cpuCanvas.value) {
      const context = cpuCanvas.value.getContext('2d')
      if (context) {
        const gradient = context.createLinearGradient(0, 0, 0, 40)
        gradient.addColorStop(0, chartTheme.primaryFill)
        gradient.addColorStop(1, 'rgba(0,0,0,0)')
        const labels = isLive.value
          ? []
          : points.map((point) => point.timestamp)
        cpuChart.value = new Chart(context, {
          type: 'line',
          plugins: [chartRevealPlugin],
          data: {
            labels,
            datasets: [{
              data: isLive.value
                ? cpuData
                : historicalSeries(
                    points,
                    (point) => point.cpu_percent,
                  ),
              borderColor: chartTheme.primary,
              borderWidth: 1.5,
              pointRadius: isLive.value ? 0 : 1.75,
              fill: true,
              backgroundColor: gradient,
              cubicInterpolationMode: 'monotone',
            }],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            normalized: true,
            spanGaps: !isLive.value,
            animation: false,
            interaction: {
              intersect: false,
              mode: 'index',
              axis: 'x',
            },
            elements: {
              line: {
                cubicInterpolationMode: 'monotone',
                borderCapStyle: 'round',
                borderJoinStyle: 'round',
              },
              point: {
                hitRadius: 14,
                hoverRadius: 3,
              },
            },
            plugins: {
              legend: { display: false },
              tooltip: {
                enabled: true,
                intersect: false,
                mode: 'index',
                position: 'nearest',
                backgroundColor: chartTheme.tooltip,
                borderColor: chartTheme.tooltipLine,
                borderWidth: 1,
                titleColor: chartTheme.tooltipTitle,
                bodyColor: chartTheme.tooltipBody,
                padding: 8,
                displayColors: false,
                callbacks: {
                  title: (items: Array<{ dataIndex?: number }>) => {
                    if (isLive.value) return 'CPU'
                    const index = Number(items[0]?.dataIndex || 0)
                    return timelineTimestamp(
                      String(labels[index] || ''),
                      true,
                    )
                  },
                  label: (context: { parsed: { y?: number } }) =>
                    `${Number(context.parsed.y || 0).toFixed(1)}%`,
                },
              },
            },
            scales: {
              x: isLive.value
                ? liveXScale()
                : { display: false },
              y: { display: false, min: 0, max: 100 },
            },
          },
        })
        revealChart(cpuChart.value, Math.min(revealSequence++ * 0.04, 0.16))
      }
    }

    if (!loadChart.value && loadCanvas.value) {
      loadChart.value = createLineChart(
        loadCanvas.value,
        'load',
        [
          {
            label: '1 min',
            data: currentSeries(load1Data, () => 0),
            borderColor: chartTheme.primary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: true,
            backgroundColor: chartTheme.primaryFill,
            cubicInterpolationMode: 'monotone',
          },
          {
            label: '5 min',
            data: currentSeries(load5Data, () => 0),
            borderColor: chartTheme.tertiary,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: true,
            backgroundColor: chartTheme.tertiaryFill,
            cubicInterpolationMode: 'monotone',
          },
          {
            label: '15 min',
            data: currentSeries(load15Data, () => 0),
            borderColor: chartTheme.warning,
            borderWidth: 1.5,
            pointRadius: isLive.value ? 0 : 1.75,
            fill: true,
            backgroundColor: chartTheme.warningFill,
            cubicInterpolationMode: 'monotone',
          },
        ],
        (value: unknown) => Number(value).toFixed(2),
        4,
        (value: number) => value.toFixed(2),
        0,
      )
    }

    if (!dnsDonutChart.value && dnsDonutCanvas.value) {
      const Chart = (window as ChartWindow).Chart
      if (Chart) {
        const hits = dnsPolicy?.value?.categoryCache || 0
        const rec = dnsPolicy?.value?.categoryRecursive || 0
        const blk = dnsPolicy?.value?.categoryBlocked || 0
        const nxd = dnsPolicy?.value?.categoryNXDomain || 0
        const total = hits + rec + blk + nxd
        const hasData = total > 0
        dnsDonutChart.value = new Chart(dnsDonutCanvas.value, {
          type: 'doughnut',
          data: {
            labels: ['Cache (Local)', 'Recursivo (Upstream)', 'Bloqueado (RPZ)', 'NXDOMAIN'],
            datasets: [{
              data: hasData ? [hits, rec, blk, nxd] : [1, 0, 0, 0],
              backgroundColor: hasData
                ? [chartTheme.success, chartTheme.primary, chartTheme.danger, chartTheme.warning]
                : [chartTheme.grid, chartTheme.grid, chartTheme.grid, chartTheme.grid],
              borderWidth: 0,
              hoverOffset: 4,
            }],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '74%',
            plugins: {
              legend: { display: false },
              tooltip: {
                enabled: hasData,
                backgroundColor: chartTheme.tooltip,
                borderColor: chartTheme.tooltipLine,
                borderWidth: 1,
                titleColor: chartTheme.tooltipTitle,
                bodyColor: chartTheme.tooltipBody,
                padding: 8,
                callbacks: {
                  label: (ctx: { label?: string; parsed?: number }) => {
                    const parsed = Number(ctx.parsed || 0)
                    const currentTotal = (dnsPolicy?.value?.categoryCache || 0) +
                      (dnsPolicy?.value?.categoryRecursive || 0) +
                      (dnsPolicy?.value?.categoryBlocked || 0) +
                      (dnsPolicy?.value?.categoryNXDomain || 0)
                    const pct = currentTotal > 0 ? ((parsed / currentTotal) * 100).toFixed(1) : '0'
                    return `${ctx.label || 'Série'}: ${parsed.toLocaleString('pt-BR')} (${pct}%)`
                  },
                },
              },
            },
          },
        })
        chartSeriesVisibility.dns.forEach((visible, index) => {
          if (!visible) dnsDonutChart.value?.toggleDataVisibility(index)
        })
      }
    }
  }

  function resolveLiveTimestamp(next: ChartSample): number {
    const arrival = Date.now()
    const reported = Number(next.timestamp || 0)
    const candidate = reported > 0 && Math.abs(reported - arrival) <= 60_000
      ? reported
      : arrival
    return Math.max(candidate, lastLiveTimestamp + 1)
  }

  function appendLiveSample(next: ChartSample) {
    const timestamp = resolveLiveTimestamp(next)
    lastLiveTimestamp = timestamp
    Object.assign(latestSample, next, { timestamp })

    const series: Array<[LiveChartPoint[], number]> = [
      [rxData, next.rx],
      [txData, next.tx],
      [lanRXData, next.lanRx],
      [lanTXData, next.lanTx],
      [diskReadData, next.diskRead],
      [diskWriteData, next.diskWrite],
      [blockedData, Math.max(0, Math.round(next.drops))],
      [allowedData, Math.max(0, Math.round(next.passes))],
      [cpuData, next.cpu],
      [load1Data, next.load1],
      [load5Data, next.load5],
      [load15Data, next.load15],
    ]

    const cutoff = timestamp - LIVE_RETENTION_MS
    const initialSpanMs = Math.min(
      LIVE_PRESENTATION_DELAY_MS,
      Math.max(MIN_SAMPLE_INTERVAL_MS, observedSampleIntervalMs),
    )
    for (const [targetSeries, value] of series) {
      // The very first sample has no left-hand neighbour. Seed a same-value
      // point just before it so a high initial reading enters horizontally
      // instead of appearing as a synthetic jump from zero. Subsequent data
      // remains one exact point per telemetry sample.
      if (targetSeries.length === 0) {
        targetSeries.push(livePoint(timestamp - initialSpanMs, value))
      }
      targetSeries.push(livePoint(timestamp, value))
      trimLiveSeries(targetSeries, cutoff)
    }
  }

  function advance(next: ChartSample) {
    const now = performance.now()
    const elapsed = Math.max(1, now - lastSampleTime)
    const measuredInterval = Math.min(
      Math.max(elapsed, MIN_SAMPLE_INTERVAL_MS),
      MAX_SAMPLE_INTERVAL_MS,
    )
    observedSampleIntervalMs = lerp(
      observedSampleIntervalMs,
      measuredInterval,
      SAMPLE_INTERVAL_ALPHA,
    )
    const duration = Math.min(
      0.68,
      Math.max(0.28, (observedSampleIntervalMs / 1000) * 0.34),
    )

    appendLiveSample(next)

    const gaugeKeys: Array<keyof SmoothedGauges> = [
      'rx', 'tx', 'lanRx', 'lanTx', 'diskRead', 'diskWrite',
    ]
    for (const key of gaugeKeys) {
      const animationKey = `gauge:${key}`
      sampleAnimations.get(animationKey)?.stop()
      if (reducedMotion.value) {
        smoothed[key] = next[key]
        continue
      }
      const playback = animate(smoothed[key], next[key], {
        duration: Math.min(duration, 0.52),
        ease: [0.16, 1, 0.3, 1],
        onUpdate: (latest) => {
          smoothed[key] = latest
        },
      })
      sampleAnimations.set(animationKey, playback)
    }
    lastSampleTime = now
  }

  function resetLiveSeries() {
    const allSeries = [
      rxData, txData, lanRXData, lanTXData, diskReadData, diskWriteData,
      blockedData, allowedData, cpuData, load1Data, load5Data, load15Data,
    ]
    for (const series of allSeries) series.splice(0, series.length)
    lastLiveTimestamp = 0
    if (latestSample.timestamp > 0) appendLiveSample(latestSample)
  }

  function toggleChartSeries(
    group: DashboardChartGroup,
    datasetIndex: number,
  ) {
    if (datasetIndex < 0 || datasetIndex >= chartSeriesVisibility[group].length) return
    const nextVisible = !chartSeriesVisibility[group][datasetIndex]
    chartSeriesVisibility[group][datasetIndex] = nextVisible
    if (group === 'dns') {
      dnsDonutChart.value?.toggleDataVisibility(datasetIndex)
      dnsDonutChart.value?.update('none')
      return
    }
    const chart = {
      load: loadChart.value,
      io: ioChart.value,
      traffic: trafficChart.value,
      block: blockChart.value,
    }[group]
    if (group === 'traffic' || group === 'io') {
      // Determine if the chart is in interleaved mode (historical: [avg, burst, avg, burst])
      // or simple mode (live: [avg, avg] — burst bands were filtered out).
      // Use the actual dataset count of the chart to decide.
      const totalDatasets = (chart?.data?.datasets?.length ?? 0)
      const expectedInterleaved = chartSeriesVisibility[group].length * 2
      const interleaved = totalDatasets >= expectedInterleaved
      if (interleaved) {
        chart?.setDatasetVisibility(datasetIndex * 2, nextVisible)
        chart?.setDatasetVisibility(datasetIndex * 2 + 1, nextVisible)
      } else {
        chart?.setDatasetVisibility(datasetIndex, nextVisible)
      }
    } else {
      chart?.setDatasetVisibility(datasetIndex, nextVisible)
    }
    chart?.update('none')
    // Sync separate WAN / LAN sub-charts using the same interleaved detection.
    if (group === 'traffic' && datasetIndex < 2) {
      const wanTotal = wanTrafficChart.value?.data?.datasets?.length ?? 0
      const wanInterleaved = wanTotal >= 4
      wanTrafficChart.value?.setDatasetVisibility(
        wanInterleaved ? datasetIndex * 2 : datasetIndex, nextVisible)
      if (wanInterleaved)
        wanTrafficChart.value?.setDatasetVisibility(datasetIndex * 2 + 1, nextVisible)
      wanTrafficChart.value?.update('none')
    }
    if (group === 'traffic' && datasetIndex >= 2) {
      const lanIdx = datasetIndex - 2
      const lanTotal = lanTrafficChart.value?.data?.datasets?.length ?? 0
      const lanInterleaved = lanTotal >= 4
      lanTrafficChart.value?.setDatasetVisibility(
        lanInterleaved ? lanIdx * 2 : lanIdx, nextVisible)
      if (lanInterleaved)
        lanTrafficChart.value?.setDatasetVisibility(lanIdx * 2 + 1, nextVisible)
      lanTrafficChart.value?.update('none')
    }
  }

  function liveCharts(): ChartInstance[] {
    return [
      trafficChart.value,
      wanTrafficChart.value,
      lanTrafficChart.value,
      ioChart.value,
      loadChart.value,
      blockChart.value,
      cpuChart.value,
    ].filter((chart): chart is ChartInstance => chart !== null)
  }

  function updateLiveViewport(now: number) {
    const maximum = now - LIVE_PRESENTATION_DELAY_MS
    const minimum = maximum - LIVE_WINDOW_MS
    for (const chart of liveCharts()) {
      const x = chart.options.scales?.x
      if (!x) continue
      x.min = minimum
      x.max = maximum
      chart.update('none')
    }
  }

  function destroyCharts() {
    for (const playback of revealAnimations) playback.stop()
    revealAnimations.clear()
    cpuChart.value?.destroy()
    ioChart.value?.destroy()
    loadChart.value?.destroy()
    trafficChart.value?.destroy()
    wanTrafficChart.value?.destroy()
    lanTrafficChart.value?.destroy()
    blockChart.value?.destroy()
    dnsDonutChart.value?.destroy()
    cpuChart.value = null
    ioChart.value = null
    loadChart.value = null
    trafficChart.value = null
    wanTrafficChart.value = null
    lanTrafficChart.value = null
    blockChart.value = null
    dnsDonutChart.value = null
  }

  async function rebuildCharts() {
    const generation = ++rebuildGeneration
    await nextTick()
    if (generation !== rebuildGeneration) return
    destroyCharts()
    if (pageActive.value) {
      initializeCharts()
    }
  }

  function renderFrame(now: number) {
    if (!pageActive.value) {
      animationFrame = undefined
      return
    }

    if (isLive.value && now - lastLiveFrame >= LIVE_FRAME_INTERVAL_MS) {
      updateLiveViewport(Date.now())
      lastLiveFrame = now
    }

    animationFrame = window.requestAnimationFrame(renderFrame)
  }

  async function startRendering() {
    if (animationFrame !== undefined) return
    await nextTick()
    if (!cpuChart.value) await rebuildCharts()
    lastLiveFrame = performance.now()
    animationFrame = window.requestAnimationFrame(renderFrame)
  }

  function stopRendering() {
    if (animationFrame !== undefined) {
      window.cancelAnimationFrame(animationFrame)
      animationFrame = undefined
    }
  }

  function updateDNSDonutData() {
    if (!dnsDonutChart.value || !dnsPolicy?.value) return
    const hits = dnsPolicy.value.categoryCache || 0
    const rec = dnsPolicy.value.categoryRecursive || 0
    const blk = dnsPolicy.value.categoryBlocked || 0
    const nxd = dnsPolicy.value.categoryNXDomain || 0
    const total = hits + rec + blk + nxd
    const hasData = total > 0
    const chart = dnsDonutChart.value as ChartInstance & {
      data: { datasets: Array<{ data: number[]; backgroundColor: string[] }> }
    }
    if (chart.data.datasets[0]) {
      chart.data.datasets[0].data = hasData ? [hits, rec, blk, nxd] : [1, 0, 0, 0]
      chart.data.datasets[0].backgroundColor = hasData
        ? [chartTheme.success, chartTheme.primary, chartTheme.danger, chartTheme.warning]
        : [chartTheme.grid, chartTheme.grid, chartTheme.grid, chartTheme.grid]
      chart.update('none')
    }
  }

  watch(sample, (value) => advance(value), {
    deep: true,
    immediate: true,
  })
  if (dnsPolicy) {
    watch(dnsPolicy, () => updateDNSDonutData(), {
      deep: true,
    })
  }
  watch(isLive, (live) => {
    if (live && rxData.length === 0) resetLiveSeries()
    if (pageActive.value) void rebuildCharts()
  })
  watch(gatewayMode, () => {
    if (pageActive.value) void rebuildCharts()
  })
  watch(compactLayout, () => {
    if (pageActive.value) void rebuildCharts()
  })
  watch(timeline, () => {
    if (pageActive.value && !isLive.value) void rebuildCharts()
  })
  watch(appTheme.currentTheme, () => {
    chartTheme = getChartTheme()
    if (pageActive.value) void rebuildCharts()
  })
  watch(pageActive, (active) => {
    if (active) {
      void rebuildCharts()
      void startRendering()
    } else {
      stopRendering()
      destroyCharts()
    }
  })

  onMounted(() => {
    if (pageActive.value) {
      void rebuildCharts()
      void startRendering()
    }
  })

  onBeforeUnmount(() => {
    stopRendering()
    destroyCharts()
    for (const playback of sampleAnimations.values()) playback.stop()
    sampleAnimations.clear()
  })

  return {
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
  }
}
