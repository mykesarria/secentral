<script setup lang="ts">
import { ref } from 'vue'
import UiDateTimePicker from '@/shared/ui/UiDateTimePicker.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import {
  AnimatePresence,
  Motion,
} from 'motion-v'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'

import DashboardAnimatedValue from './components/DashboardAnimatedValue.vue'
import DashboardMotionButton from './components/DashboardMotionButton.vue'
import DashboardServicesCard from './components/DashboardServicesCard.vue'
import DashboardLogsCard from './components/DashboardLogsCard.vue'
import DashboardUpdatesCard from './components/DashboardUpdatesCard.vue'
import DashboardUpdatesModal from './components/DashboardUpdatesModal.vue'
import { dashboardCopy } from './dashboard.copy'
import {
  formatAlertEndpoint,
  formatAlertTime,
  severityBand,
  severityLabel,
} from '@/features/ids-ips/useIdsIps'
import type { DashboardLayoutPreset, DashboardTimeRange } from './types'
import { useDashboard } from './useDashboard'

const chartTimeRangeOptions = [
  { value: 'live', label: 'Ao vivo' },
  { value: '15', label: 'Últimos 15 minutos' },
  { value: '60', label: 'Última 1 hora' },
  { value: '360', label: 'Últimas 6 horas' },
  { value: '1440', label: 'Últimas 24 horas' },
  { value: '10080', label: 'Últimos 7 dias' },
  { value: 'custom', label: 'Período personalizado' },
] satisfies readonly UiSelectOption[]

const dashboardLayoutOptions = [
  { value: 'compact', label: dashboardCopy.layout.compact },
  { value: 'mixed', label: dashboardCopy.layout.mixed },
] satisfies readonly UiSelectOption[]

const {
  pageRoot,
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
  dashboardLayout,
  compactLayout,
  chartCustomFrom,
  chartCustomTo,
  chartTimelineLoading,
  chartTimelineError,
  chartPeriodLabel,
  chartPeriodDetail,
  gatewayMode,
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
  updateCheckLabel,
  loadUpdates,
  openUpdatesModal,
  closeUpdatesModal,
} = useDashboard()

const hoveredMetricCard = ref<number | null>(null)

function metricCardMotion(cardIndex: number) {
  return hoveredMetricCard.value === cardIndex
    ? { y: -3, scale: 1.007 }
    : { y: 0, scale: 1 }
}

function setMetricCardHover(cardIndex: number | null) {
  hoveredMetricCard.value = cardIndex
}

function bindDashboardRoot(element: unknown) {
  const root = element instanceof HTMLElement ? element : null
  pageRoot.value = root
}

function selectChartTimeRange(value: UiSelectValue) {
  setChartTimeRange(value as DashboardTimeRange)
}

function selectDashboardLayout(value: UiSelectValue) {
  setDashboardLayout(value as DashboardLayoutPreset)
}
</script>

<template>
  <div
    id="page-dashboard"
    :ref="bindDashboardRoot"
    class="page active"
    data-native-view="dashboard"
    :data-stream-state="streamState"
  >
    <div
      v-if="metricsError && !metricsReady"
      class="dashboard-inline-error"
      role="alert"
    >
      {{ metricsError }}
    </div>

    <Motion
      as="section"
      class="dashboard-chart-controls"
      aria-label="Período do Dashboard"
      :animate="{
        opacity: chartTimelineLoading ? 0.78 : 1,
        y: chartTimelineLoading ? 1 : 0,
      }"
      :transition="{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }"
    >
      <div class="dashboard-chart-controls-copy">
        <span>{{ dashboardCopy.controls.period }}</span>
        <AnimatePresence mode="wait">
          <Motion
            :key="`${chartPeriodLabel}-${chartPeriodDetail}`"
            as="small"
            :class="{ 'is-error': chartTimelineError }"
            aria-live="polite"
            :initial="{ opacity: 0, y: 3 }"
            :animate="{ opacity: 1, y: 0 }"
            :exit="{ opacity: 0, y: -3 }"
            :transition="{ duration: 0.18 }"
          >
            {{ chartPeriodLabel }} · {{ chartPeriodDetail }}
          </Motion>
        </AnimatePresence>
      </div>
      <div class="dashboard-chart-controls-fields">
        <label class="dashboard-layout-control">
          <span>{{ dashboardCopy.controls.layout }}</span>
          <UiSelect
            id="dashboard-layout"
            :model-value="dashboardLayout"
            :options="dashboardLayoutOptions"
            aria-label="Selecionar layout do Dashboard"
            compact
            @update:model-value="selectDashboardLayout"
          />
        </label>
        <UiSelect
          id="dashboard-chart-period"
          :model-value="chartTimeRange"
          :options="chartTimeRangeOptions"
          aria-label="Selecionar período do Dashboard"
          compact
          @update:model-value="selectChartTimeRange"
        />
        <template v-if="chartTimeRange === 'custom'">
          <UiDateTimePicker
            id="dashboard-chart-from"
            :model-value="chartCustomFrom"
            aria-label="Data e hora inicial do Dashboard"
            @update:model-value="setChartCustomFrom"
          />
          <span class="dashboard-chart-range-separator">até</span>
          <UiDateTimePicker
            id="dashboard-chart-to"
            :model-value="chartCustomTo"
            aria-label="Data e hora final do Dashboard"
            @update:model-value="setChartCustomTo"
          />
        </template>
        <Motion
          v-if="chartTimelineLoading"
          as="span"
          class="dashboard-chart-loading"
          role="status"
          aria-label="Carregando histórico do Dashboard"
          :animate="{ rotate: 360 }"
          :transition="{ duration: 0.8, repeat: Infinity, ease: 'linear' }"
        ></Motion>
      </div>
    </Motion>

    <div class="metric-grid">
      <Motion
        :animate="metricCardMotion(0)"
        :transition="{ type: 'spring', stiffness: 400, damping: 30, mass: 0.7 }"
        class="mcard mcard-primary c-blue"
        @hover-start="setMetricCardHover(0)"
        @hover-end="setMetricCardHover(null)"
      >
        <div class="mcard-main-content">
          <Motion as="div" id="lbl-rx" class="mlabel" :initial="{ opacity: 0, y: 4 }" :animate="{ opacity: 1, y: 0 }">{{ rxCardLabel }}</Motion>
          <DashboardAnimatedValue id="d-wan-in" class="num-hero" :value="downloadValue" />
          <Motion
            as="div"
            id="d-wan-pps"
            class="msub"
            :initial="{ opacity: 0, y: 4 }"
            :animate="{ opacity: 1, y: 0 }"
            :transition="{ delay: 0.12 }"
          >
            {{ wanTrafficDetail }}
          </Motion>
        </div>
        <div class="mcard-side-metrics">
          <div class="mcard-side-item" :title="gatewayMode ? 'Taxa de pacotes de entrada WAN' : 'Taxa de pacotes recebidos'">
            <span class="mcard-side-label">{{ gatewayMode ? 'WAN PPS' : 'PPS' }}</span>
            <span class="mcard-side-val num">{{ rxPpsLabel }}</span>
          </div>
          <div class="mcard-side-item" :title="gatewayMode ? 'Latência até o gateway externo' : 'Tempo de ida e volta'">
            <span class="mcard-side-label">{{ gatewayMode ? 'Latência' : 'RTT' }}</span>
            <span class="mcard-side-val num">{{ wanLatencyLabel }}</span>
          </div>
          <div class="mcard-side-item" :title="gatewayMode ? 'Perda estimada de pacotes' : 'Descartes de pacotes na entrada'">
            <span class="mcard-side-label">{{ gatewayMode ? 'Perda' : 'Drops' }}</span>
            <span class="mcard-side-val num">{{ gatewayMode ? wanLossLabel : hostDropsLabel }}</span>
          </div>
        </div>
      </Motion>
      <Motion
        :animate="metricCardMotion(1)"
        :transition="{ type: 'spring', stiffness: 400, damping: 30, mass: 0.7 }"
        class="mcard mcard-primary c-teal"
        @hover-start="setMetricCardHover(1)"
        @hover-end="setMetricCardHover(null)"
      >
        <div class="mcard-main-content">
          <Motion as="div" id="lbl-tx" class="mlabel" :initial="{ opacity: 0, y: 4 }" :animate="{ opacity: 1, y: 0 }">{{ txCardLabel }}</Motion>
          <DashboardAnimatedValue id="d-lan-out" class="num-hero" :value="uploadValue" />
          <Motion
            as="div"
            id="d-conns"
            class="msub"
            :initial="{ opacity: 0, y: 4 }"
            :animate="{ opacity: 1, y: 0 }"
            :transition="{ delay: 0.12 }"
          >
            {{ lanTrafficDetail }}
          </Motion>
        </div>
        <div class="mcard-side-metrics">
          <div class="mcard-side-item" :title="gatewayMode ? 'Taxa de pacotes da rede local' : 'Taxa de pacotes enviados'">
            <span class="mcard-side-label">{{ gatewayMode ? 'LAN PPS' : 'PPS' }}</span>
            <span class="mcard-side-val num">{{ gatewayMode ? lanTxPpsLabel : txPpsLabel }}</span>
          </div>
          <div class="mcard-side-item" :title="gatewayMode ? 'Dispositivos ativos na rede local' : 'Sockets de rede ativos'">
            <span class="mcard-side-label">{{ gatewayMode ? 'Hosts' : 'Sockets' }}</span>
            <span class="mcard-side-val num">{{ gatewayMode ? lanActiveHostsLabel : hostActiveSocketsLabel }}</span>
          </div>
          <div class="mcard-side-item" :title="gatewayMode ? 'Tráfego comutado interno da LAN' : 'Pico observado'">
            <span class="mcard-side-label">{{ gatewayMode ? 'LAN↔LAN' : 'Pico' }}</span>
            <span class="mcard-side-val num">{{ gatewayMode ? lanInterTrafficLabel : hostPeakLabel }}</span>
          </div>
        </div>
      </Motion>
      <Motion
        :animate="metricCardMotion(2)"
        :transition="{ type: 'spring', stiffness: 400, damping: 30, mass: 0.7 }"
        class="mcard c-red"
        @hover-start="setMetricCardHover(2)"
        @hover-end="setMetricCardHover(null)"
      >
        <Motion as="div" class="mlabel" :initial="{ opacity: 0, y: 4 }" :animate="{ opacity: 1, y: 0 }">Bloqueios DNS</Motion>
        <DashboardAnimatedValue id="d-blocked" class="num-hero" :value="dnsBlockedLabel" />
        <Motion as="div" class="msub" :initial="{ opacity: 0, y: 4 }" :animate="{ opacity: 1, y: 0 }" :transition="{ delay: 0.12 }">{{ dnsBlockedSublabel }}</Motion>
      </Motion>
      <Motion
        :animate="metricCardMotion(3)"
        :transition="{ type: 'spring', stiffness: 400, damping: 30, mass: 0.7 }"
        class="mcard c-amber"
        @hover-start="setMetricCardHover(3)"
        @hover-end="setMetricCardHover(null)"
      >
        <Motion as="div" class="mlabel" :initial="{ opacity: 0, y: 4 }" :animate="{ opacity: 1, y: 0 }">Alertas IDS</Motion>
        <DashboardAnimatedValue id="d-ids-alerts" class="num-hero" :value="idsAlertsLabel" />
        <Motion as="div" class="msub" :initial="{ opacity: 0, y: 4 }" :animate="{ opacity: 1, y: 0 }" :transition="{ delay: 0.12 }">{{ idsAlertsSublabel }}</Motion>
      </Motion>
    </div>

    <Motion
      :class="[
        'dashboard-layout-grid',
        compactLayout ? 'is-compact' : 'is-mixed',
        gatewayMode ? 'is-gateway' : 'is-host',
        chartIsLive ? 'is-live' : 'is-history',
      ]"
      :animate="{
        opacity: chartTimelineLoading ? 0.62 : 1,
        y: chartTimelineLoading ? 3 : 0,
      }"
      :transition="{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }"
    >
      <div class="card dashboard-system-card">
        <div class="card-header">
          <span class="card-title">{{ dashboardCopy.system.title }}</span>
        </div>
        <div class="card-body">
          <div class="sys-stat-block">
            <div class="sys-stat-header">
              <span class="sys-stat-title">
                {{ dashboardCopy.system.cpuUsage }}
              </span>
              <span id="gs-cpu" class="sys-stat-val">
                {{ cpuSummary }}
              </span>
            </div>
            <div class="dashboard-cpu-chart">
              <canvas
                id="cpuMiniChart"
                ref="cpuCanvas"
                width="538"
                height="40"
              ></canvas>
            </div>
            <div class="sys-stat-bar-bg">
              <div
                id="g-cpu"
                class="sys-stat-bar dashboard-telemetry-bar"
                :style="{ background: cpuColor, transform: `scaleX(${cpuPercent / 100})` }"
              ></div>
            </div>
          </div>

          <div class="sys-stat-block">
            <div class="sys-stat-header">
              <span class="sys-stat-title">
                {{ dashboardCopy.system.temperature }}
              </span>
              <span id="gv-temp" class="sys-stat-val" :title="temperatureDescription">
                {{ temperatureLabel }}
              </span>
            </div>
            <div class="sys-stat-bar-bg">
              <div
                id="g-temp"
                class="sys-stat-bar dashboard-telemetry-bar"
                :class="{ 'is-unavailable': !metrics.cpuTempAvailable }"
                :style="metrics.cpuTempAvailable
                  ? { background: temperatureColor, transform: `scaleX(${temperaturePercent / 100})` }
                  : { transform: 'scaleX(1)', opacity: '0.18' }"
              ></div>
            </div>
          </div>

          <div class="sys-stat-block">
            <div class="sys-stat-header">
              <span class="sys-stat-title">
                {{ dashboardCopy.system.memoryUsage }}
              </span>
              <span id="gv-ram" class="sys-stat-val">
                {{ memoryLabel }}
              </span>
            </div>
            <div class="sys-stat-bar-bg">
              <div
                id="g-ram"
                class="sys-stat-bar dashboard-telemetry-bar"
                :style="{ background: memoryColor, transform: `scaleX(${memoryPercent / 100})` }"
              ></div>
            </div>
            <div id="gs-ram" class="dashboard-stat-sub">
              {{ memoryTotalLabel }}
            </div>
          </div>

          <div class="sys-stat-block">
            <div class="sys-stat-header">
              <span class="sys-stat-title">
                {{ dashboardCopy.system.diskUsage }}
              </span>
              <span id="gv-disk" class="sys-stat-val">
                {{ diskLabel }}
              </span>
            </div>
            <div class="sys-stat-bar-bg">
              <div
                id="g-disk"
                class="sys-stat-bar dashboard-telemetry-bar"
                :style="{ background: diskColor, transform: `scaleX(${diskPercent / 100})` }"
              ></div>
            </div>
            <div id="gs-disk" class="dashboard-stat-sub">
              {{ diskTotalLabel }}
            </div>
          </div>

          <div class="sys-uptime">
            {{ dashboardCopy.system.uptime }}:
            <span id="gv-uptime" class="num dashboard-uptime-value">
              {{ uptimeLabel }}
            </span>
          </div>
        </div>
      </div>

      <div class="dashboard-io-stack">
        <div class="card dashboard-load-card">
          <div class="card-header">
            <span class="card-title">Carga da CPU</span>
            <span id="d-load-avg" class="num dashboard-card-summary">
              {{ loadSummary }}
            </span>
          </div>
          <div class="card-body dashboard-io-body">
            <div class="dashboard-fill-chart dashboard-load-chart-wrap">
              <canvas
                id="loadChart"
                ref="loadCanvas"
                role="img"
                aria-label="Carga da CPU em 1, 5 e 15 minutos"
              ></canvas>
            </div>
          </div>
          <div class="dashboard-chart-legend dashboard-chart-legend-load">
            <span class="dashboard-legend-item">
              <span class="nav-dot dashboard-dot-rx"></span>
              1 min
            </span>
            <span class="dashboard-legend-item">
              <span class="nav-dot dashboard-dot-lan-rx"></span>
              5 min
            </span>
            <span class="dashboard-legend-item">
              <span class="nav-dot dashboard-dot-write"></span>
              15 min
            </span>
          </div>
        </div>

        <div class="card dashboard-io-card">
          <div class="card-header">
            <span class="card-title">I/O de Disco</span>
            <span id="d-disk-io" class="num dashboard-card-summary">
              {{ diskIOLabel }}
            </span>
          </div>
          <div class="card-body dashboard-io-body">
            <div class="dashboard-fill-chart">
              <canvas id="ioChart" ref="ioCanvas"></canvas>
            </div>
          </div>
          <div class="dashboard-chart-legend dashboard-chart-legend-io">
            <DashboardMotionButton
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.io[0] },
              ]"
              :aria-pressed="chartSeriesVisibility.io[0] ? 'true' : 'false'"
              :title="
                chartSeriesVisibility.io[0]
                  ? 'Ocultar série Leitura'
                  : 'Mostrar série Leitura'
              "
              @click="toggleChartSeries('io', 0)"
            >
              <span class="nav-dot dashboard-dot-read"></span>
              Leitura
            </DashboardMotionButton>
            <DashboardMotionButton
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.io[1] },
              ]"
              :aria-pressed="chartSeriesVisibility.io[1] ? 'true' : 'false'"
              :title="
                chartSeriesVisibility.io[1]
                  ? 'Ocultar série Escrita'
                  : 'Mostrar série Escrita'
              "
              @click="toggleChartSeries('io', 1)"
            >
              <span class="nav-dot dashboard-dot-write"></span>
              Escrita
            </DashboardMotionButton>
          </div>
        </div>
      </div>
    <div class="two-col dashboard-operations-grid">
      <div class="dashboard-card-stack">
        <div
          v-if="!compactLayout || !gatewayMode"
          v-memo="[
            gatewayMode, chartIsLive, trafficRXLabel, trafficTXLabel,
            trafficLANRXLabel, trafficLANTXLabel,
            chartSeriesVisibility.traffic[0], chartSeriesVisibility.traffic[1],
            chartSeriesVisibility.traffic[2], chartSeriesVisibility.traffic[3],
          ]"
          class="card dashboard-traffic-card"
        >
          <div class="card-header">
            <span id="traffic-chart-title" class="card-title">
              {{ gatewayMode ? 'Tráfego WAN × LAN' : 'Tráfego' }}
            </span>
          </div>
          <div class="card-body dashboard-chart-body dashboard-traffic-chart-body">
            <canvas
              id="trafficChart"
              ref="trafficCanvas"
            ></canvas>
          </div>
          <div id="traffic-legend" class="dashboard-chart-legend dashboard-traffic-inline-legend">
            <DashboardMotionButton
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.traffic[0] },
              ]"
              :aria-pressed="
                chartSeriesVisibility.traffic[0] ? 'true' : 'false'
              "
              :title="
                chartSeriesVisibility.traffic[0]
                  ? `Ocultar série ${trafficRXLabel}`
                  : `Mostrar série ${trafficRXLabel}`
              "
              @click="toggleChartSeries('traffic', 0)"
            >
              <span class="nav-dot dashboard-dot-rx"></span>
              <span id="lbl-traf-wan">{{ trafficRXLabel }}</span>
            </DashboardMotionButton>
            <DashboardMotionButton
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.traffic[1] },
              ]"
              :aria-pressed="
                chartSeriesVisibility.traffic[1] ? 'true' : 'false'
              "
              :title="
                chartSeriesVisibility.traffic[1]
                  ? `Ocultar série ${trafficTXLabel}`
                  : `Mostrar série ${trafficTXLabel}`
              "
              @click="toggleChartSeries('traffic', 1)"
            >
              <span class="nav-dot dashboard-dot-tx"></span>
              <span id="lbl-traf-lan">{{ trafficTXLabel }}</span>
            </DashboardMotionButton>
            <DashboardMotionButton
              v-if="gatewayMode"
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.traffic[2] },
              ]"
              :aria-pressed="chartSeriesVisibility.traffic[2] ? 'true' : 'false'"
              :title="
                chartSeriesVisibility.traffic[2]
                  ? `Ocultar série ${trafficLANRXLabel}`
                  : `Mostrar série ${trafficLANRXLabel}`
              "
              @click="toggleChartSeries('traffic', 2)"
            >
              <span class="nav-dot dashboard-dot-lan-rx"></span>
              {{ trafficLANRXLabel }}
            </DashboardMotionButton>
            <DashboardMotionButton
              v-if="gatewayMode"
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.traffic[3] },
              ]"
              :aria-pressed="chartSeriesVisibility.traffic[3] ? 'true' : 'false'"
              :title="
                chartSeriesVisibility.traffic[3]
                  ? `Ocultar série ${trafficLANTXLabel}`
                  : `Mostrar série ${trafficLANTXLabel}`
              "
              @click="toggleChartSeries('traffic', 3)"
            >
              <span class="nav-dot dashboard-dot-lan-tx"></span>
              {{ trafficLANTXLabel }}
            </DashboardMotionButton>
          </div>
        </div>

        <template v-else>
          <div class="card dashboard-wan-traffic-card">
            <div class="card-header">
              <span class="card-title">Tráfego WAN</span>
            </div>
            <div class="card-body dashboard-chart-body dashboard-traffic-chart-body">
              <canvas
                id="wanTrafficChart"
                ref="wanTrafficCanvas"
              ></canvas>
            </div>
            <div class="dashboard-chart-legend dashboard-chart-legend-compact">
              <DashboardMotionButton
                type="button"
                :class="[
                  'dashboard-legend-item',
                  'dashboard-legend-toggle',
                  { 'is-hidden': !chartSeriesVisibility.traffic[0] },
                ]"
                :aria-pressed="chartSeriesVisibility.traffic[0] ? 'true' : 'false'"
                @click="toggleChartSeries('traffic', 0)"
              >
                <span class="nav-dot dashboard-dot-rx"></span>
                Entrada
              </DashboardMotionButton>
              <DashboardMotionButton
                type="button"
                :class="[
                  'dashboard-legend-item',
                  'dashboard-legend-toggle',
                  { 'is-hidden': !chartSeriesVisibility.traffic[1] },
                ]"
                :aria-pressed="chartSeriesVisibility.traffic[1] ? 'true' : 'false'"
                @click="toggleChartSeries('traffic', 1)"
              >
                <span class="nav-dot dashboard-dot-tx"></span>
                Saída
              </DashboardMotionButton>
            </div>
          </div>

          <div class="card dashboard-lan-traffic-card">
            <div class="card-header">
              <span class="card-title">Tráfego LAN</span>
            </div>
            <div class="card-body dashboard-chart-body dashboard-traffic-chart-body">
              <canvas
                id="lanTrafficChart"
                ref="lanTrafficCanvas"
              ></canvas>
            </div>
            <div class="dashboard-chart-legend dashboard-chart-legend-compact">
              <DashboardMotionButton
                type="button"
                :class="[
                  'dashboard-legend-item',
                  'dashboard-legend-toggle',
                  { 'is-hidden': !chartSeriesVisibility.traffic[2] },
                ]"
                :aria-pressed="chartSeriesVisibility.traffic[2] ? 'true' : 'false'"
                @click="toggleChartSeries('traffic', 2)"
              >
                <span class="nav-dot dashboard-dot-lan-rx"></span>
                Entrada
              </DashboardMotionButton>
              <DashboardMotionButton
                type="button"
                :class="[
                  'dashboard-legend-item',
                  'dashboard-legend-toggle',
                  { 'is-hidden': !chartSeriesVisibility.traffic[3] },
                ]"
                :aria-pressed="chartSeriesVisibility.traffic[3] ? 'true' : 'false'"
                @click="toggleChartSeries('traffic', 3)"
              >
                <span class="nav-dot dashboard-dot-lan-tx"></span>
                Saída
              </DashboardMotionButton>
            </div>
          </div>
        </template>

        <div class="card dashboard-dns-card">
          <div class="card-header">
            <span class="card-title">
              DNS — Bloqueados × Permitidos
            </span>
            <span
              :class="[
                'dashboard-chart-source',
                { 'is-unavailable': !dnsChartAvailable },
              ]"
            >
              {{ dnsChartSourceLabel }}
            </span>
          </div>
          <div class="card-body dashboard-chart-body">
            <div class="dashboard-block-chart">
              <canvas
                id="blockChart"
                ref="blockCanvas"
              ></canvas>
              <div
                v-if="!dnsChartAvailable && !chartTimelineLoading"
                class="dashboard-chart-empty"
                role="status"
              >
                {{ dnsChartEmptyMessage }}
              </div>
            </div>
          </div>
          <div class="dashboard-chart-legend">
            <DashboardMotionButton
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.block[0] },
              ]"
              :aria-pressed="chartSeriesVisibility.block[0] ? 'true' : 'false'"
              :title="
                chartSeriesVisibility.block[0]
                  ? 'Ocultar série Bloqueados'
                  : 'Mostrar série Bloqueados'
              "
              @click="toggleChartSeries('block', 0)"
            >
              <span class="nav-dot dashboard-dot-blocked"></span>
              Bloqueados
            </DashboardMotionButton>
            <DashboardMotionButton
              type="button"
              :class="[
                'dashboard-legend-item',
                'dashboard-legend-toggle',
                { 'is-hidden': !chartSeriesVisibility.block[1] },
              ]"
              :aria-pressed="chartSeriesVisibility.block[1] ? 'true' : 'false'"
              :title="
                chartSeriesVisibility.block[1]
                  ? 'Ocultar série Permitidos'
                  : 'Mostrar série Permitidos'
              "
              @click="toggleChartSeries('block', 1)"
            >
              <span class="nav-dot dashboard-dot-allowed"></span>
              Permitidos
            </DashboardMotionButton>
          </div>
        </div>
      </div>

      <div class="two-col dashboard-health-grid dashboard-health-section">
            <div class="card dashboard-dns-donut-card">
              <div class="card-header">
                <span class="card-title">{{ dashboardCopy.dns.statistics }}</span>
                <span class="pill pill-ok">{{ dnsHitRateLabel }} cache</span>
              </div>
              <div class="card-body">
                <div class="dashboard-dns-donut-wrap">
                  <div class="dashboard-dns-donut-chart-container">
                    <canvas id="dnsDonutChart" ref="dnsDonutCanvas"></canvas>
                    <div class="dashboard-dns-donut-center">
                      <div class="num dns-donut-hit-num">{{ dnsHitRateLabel }}</div>
                      <div class="dns-donut-sub">em cache</div>
                    </div>
                  </div>
                  <div class="dashboard-dns-donut-legend">
                    <DashboardMotionButton
                      type="button"
                      :class="['dns-legend-row', 'dashboard-legend-toggle', { 'is-hidden': !chartSeriesVisibility.dns[0] }]"
                      :aria-pressed="chartSeriesVisibility.dns[0] ? 'true' : 'false'"
                      :title="chartSeriesVisibility.dns[0] ? 'Ocultar consultas em cache' : 'Mostrar consultas em cache'"
                      @click="toggleChartSeries('dns', 0)"
                    >
                      <span><span class="nav-dot dashboard-dot-allowed"></span>Cache</span>
                      <span class="num dns-legend-val">{{ dnsCacheHitsLabel }}</span>
                    </DashboardMotionButton>
                    <DashboardMotionButton
                      type="button"
                      :class="['dns-legend-row', 'dashboard-legend-toggle', { 'is-hidden': !chartSeriesVisibility.dns[1] }]"
                      :aria-pressed="chartSeriesVisibility.dns[1] ? 'true' : 'false'"
                      :title="chartSeriesVisibility.dns[1] ? 'Ocultar consultas recursivas' : 'Mostrar consultas recursivas'"
                      @click="toggleChartSeries('dns', 1)"
                    >
                      <span><span class="nav-dot dashboard-dot-rx"></span>Recursivo</span>
                      <span class="num dns-legend-val">{{ dnsRecursiveLabel }}</span>
                    </DashboardMotionButton>
                    <DashboardMotionButton
                      type="button"
                      :class="['dns-legend-row', 'dashboard-legend-toggle', { 'is-hidden': !chartSeriesVisibility.dns[2] }]"
                      :aria-pressed="chartSeriesVisibility.dns[2] ? 'true' : 'false'"
                      :title="chartSeriesVisibility.dns[2] ? 'Ocultar consultas bloqueadas' : 'Mostrar consultas bloqueadas'"
                      @click="toggleChartSeries('dns', 2)"
                    >
                      <span><span class="nav-dot dashboard-dot-blocked"></span>Bloqueado</span>
                      <span class="num dns-legend-val">{{ dnsBlockedCountLabel }}</span>
                    </DashboardMotionButton>
                    <DashboardMotionButton
                      type="button"
                      :class="['dns-legend-row', 'dashboard-legend-toggle', { 'is-hidden': !chartSeriesVisibility.dns[3] }]"
                      :aria-pressed="chartSeriesVisibility.dns[3] ? 'true' : 'false'"
                      :title="chartSeriesVisibility.dns[3] ? 'Ocultar respostas NXDOMAIN' : 'Mostrar respostas NXDOMAIN'"
                      @click="toggleChartSeries('dns', 3)"
                    >
                      <span><span class="nav-dot dashboard-dot-write"></span>NXDOMAIN</span>
                      <span class="num dns-legend-val">{{ dnsNXDomainLabel }}</span>
                    </DashboardMotionButton>
                  </div>
                </div>
              </div>
            </div>

            <div class="card dashboard-conntrack-card">
              <div class="card-header">
                <span class="card-title">Tabela de estados</span>
                <span
                  id="ct-pct-pill"
                  :class="['pill', 'dashboard-conntrack-pill', conntrackPillClass]"
                >
                  {{ conntrackPercentLabel }}
                </span>
              </div>
              <div class="card-body">
                <div class="dashboard-conntrack">
                  <div class="dashboard-conntrack-gauge">
                    <svg viewBox="0 0 36 36">
                      <path
                        d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                        fill="none"
                        stroke="var(--bg4)"
                        stroke-width="3"
                      ></path>
                      <path
                        id="g-conntrack-radial"
                        class="dashboard-conntrack-progress"
                        d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                        fill="none"
                        :stroke="conntrackColor"
                        :stroke-dasharray="`${conntrackPercent} 100`"
                        stroke-width="3"
                      ></path>
                    </svg>
                    <div class="dashboard-conntrack-center">
                      <div id="gv-conntrack" class="num">
                        {{ conntrackActiveLabel }}
                      </div>
                      <div class="dashboard-conntrack-active-label">
                        {{ conntrackActiveCaption }}
                      </div>
                    </div>
                  </div>
                  <div class="dashboard-conntrack-details">
                    <div class="dashboard-conntrack-capacity">
                      <span>Capacidade</span>
                      <span id="gs-conntrack" class="num">
                        {{ conntrackMaxLabel }}
                      </span>
                    </div>
                    <div class="dashboard-divider"></div>
                    <div class="dashboard-protocols">
                      <div>
                        <span>
                          <span class="nav-dot dashboard-dot-tcp"></span>
                          TCP
                        </span>
                        <span id="ct-tcp" class="num">
                          {{ conntrackTCPLabel }}
                        </span>
                      </div>
                      <div>
                        <span>
                          <span class="nav-dot dashboard-dot-udp"></span>
                          UDP
                        </span>
                        <span id="ct-udp" class="num">
                          {{ conntrackUDPLabel }}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

        <DashboardUpdatesCard
          :updates="updates"
          :loaded="updatesLoaded"
          :loading="updatesLoading"
          :forced-check="forcedUpdateCheck"
          :check-failed="updateCheckFailed"
          :error="updatesError"
          :check-label="updateCheckLabel"
          @check="loadUpdates(true)"
          @open="openUpdatesModal"
        />

        <DashboardServicesCard
          :services="metrics.processHealth"
          :memory-total-mb="metrics.memoryTotalMB"
        />
      </div>
    </div>

    <div class="two-col dashboard-final-grid">
      <div class="card dashboard-interfaces-card">
        <div class="card-header">
          <span class="card-title">Interfaces de rede</span>
          <span class="dashboard-interface-count">{{ interfaceCountLabel }}</span>
        </div>
        <div class="card-body dashboard-interface-body">
          <div
            class="dashboard-interface-list"
            :class="{ 'is-expanded': interfacesExpanded }"
          >
            <div
              v-if="visibleInterfaceRows[0]"
              id="dash-iface-0"
              class="iface-row"
              :class="{ 'is-down': !visibleInterfaceRows[0].up }"
              :title="visibleInterfaceRows[0].ip"
            >
              <span id="dash-iface-name-0" class="iface-name">
                {{ visibleInterfaceRows[0].name }}
              </span>
              <span id="dash-iface-type-0" class="iface-type">
                {{ visibleInterfaceRows[0].type }}
              </span>
              <div class="iface-bar-wrap">
                <div
                  id="db0"
                  class="iface-bar dashboard-interface-bar dashboard-telemetry-bar"
                  :style="{ transform: `scaleX(${visibleInterfaceRows[0].trafficPercent / 100})` }"
                ></div>
              </div>
              <span id="dv0" class="iface-val">
                {{ visibleInterfaceRows[0].traffic }}
              </span>
            </div>
            <div
              v-for="networkInterface in visibleInterfaceRows.slice(1)"
              :id="`dash-iface-${networkInterface.id}`"
              :key="networkInterface.id"
              class="iface-row"
              :class="{ 'is-down': !networkInterface.up }"
              :title="networkInterface.ip"
            >
              <span class="iface-name">{{ networkInterface.name }}</span>
              <span class="iface-type">{{ networkInterface.type }}</span>
              <div class="iface-bar-wrap">
                <div
                  class="iface-bar dashboard-interface-bar dashboard-telemetry-bar"
                  :style="{ transform: `scaleX(${networkInterface.trafficPercent / 100})` }"
                ></div>
              </div>
              <span class="iface-val">{{ networkInterface.traffic }}</span>
            </div>
            <div v-if="!visibleInterfaceRows.length" class="dashboard-interface-empty">
              Nenhuma interface de rede detectada.
            </div>
          </div>
          <DashboardMotionButton
            v-if="hiddenInterfaceCount || interfacesExpanded"
            type="button"
            class="dashboard-interface-toggle"
            @click="toggleInterfacesExpanded"
          >
            {{
              interfacesExpanded
                ? 'Mostrar menos'
                : `Ver mais ${hiddenInterfaceCount} interface(s)`
            }}
          </DashboardMotionButton>
          <div id="dash-netinfo" class="dashboard-netinfo">
            <div>
              <span>{{ gatewayMode ? 'IP WAN' : 'IP principal' }}</span>
              <span id="dash-ip" class="num">{{ interfaceIP }}</span>
            </div>
            <div>
              <span>Gateway</span>
              <span id="dash-gw" class="num">{{ gatewayLabel }}</span>
            </div>
            <div>
              <span>DNS local</span>
              <span id="dash-dns" class="num">{{ dnsLabel }}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="card dashboard-ids-card">
        <div class="card-header">
          <span class="card-title">Alertas IDS recentes</span>
          <span class="dashboard-ids-period">{{ chartPeriodLabel }}</span>
        </div>
        <div id="ids-alert-body-dash" class="card-body dashboard-ids-body">
          <div v-if="idsAlertsError" class="dashboard-ids-empty is-error">
            <div>!</div>
            {{ idsAlertsError }}
          </div>
          <div v-else-if="idsAlertsLoading && !idsAlertsLoaded" class="dashboard-ids-empty">
            <Motion
              as="div"
              class="dashboard-ids-spinner"
              aria-hidden="true"
              :animate="{ rotate: 360 }"
              :transition="{ duration: 0.8, repeat: Infinity, ease: 'linear' }"
            ></Motion>
            Lendo eventos EVE do Suricata…
          </div>
          <div v-else-if="idsAlertHistory.alerts.length" class="dashboard-ids-list">
            <div v-for="alert in idsAlertHistory.alerts" :key="`${alert.timestamp}-${alert.signature_id}-${alert.source_ip}-${alert.dest_ip}`" class="dashboard-ids-row">
              <span :class="['badge', `sev-${severityBand(alert.severity)}`]">{{ severityLabel(alert.severity) }}</span>
              <div><strong>{{ alert.signature }}</strong><span>{{ formatAlertEndpoint(alert.source_ip, alert.source_port) }} → {{ formatAlertEndpoint(alert.dest_ip, alert.dest_port) }}</span></div>
              <time>{{ formatAlertTime(alert.timestamp) }}</time>
            </div>
          </div>
          <div v-else class="dashboard-ids-empty">
            <div>🛡️</div>
            Nenhuma ocorrência no período selecionado.
          </div>
        </div>
        <footer v-if="idsAlertsLoaded && !idsAlertsError" class="dashboard-ids-pagination">
          <span>{{ idsAlertHistory.total.toLocaleString('pt-BR') }} evento(s)</span>
          <div><button type="button" class="btn btn-ghost" :disabled="idsAlertPage <= 1 || idsAlertsLoading" @click="setIdsAlertPage(idsAlertPage - 1)">‹</button><span class="num">{{ idsAlertPage }} / {{ idsAlertPages }}</span><button type="button" class="btn btn-ghost" :disabled="idsAlertPage >= idsAlertPages || idsAlertsLoading" @click="setIdsAlertPage(idsAlertPage + 1)">›</button></div>
        </footer>
      </div>
    </div>

      <DashboardLogsCard v-if="compactLayout" />
    </Motion>

    <DashboardUpdatesModal
      :open="updatesModalOpen"
      :packages="updates.packages"
      :loaded="updatesLoaded"
      :error="updatesError"
      @close="closeUpdatesModal"
    />
  </div>
</template>

<style src="./dashboard.css"></style>
