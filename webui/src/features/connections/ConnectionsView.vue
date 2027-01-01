<script setup lang="ts">
import UiDateTimePicker from '@/shared/ui/UiDateTimePicker.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'

import type {
  ConnectionSort,
  ConnectionTimeRange,
  ConnectionTopItem,
} from './types'
import { useConnections } from './useConnections'

const protocolOptions = [
  { value: '', label: 'Todos' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'icmp', label: 'ICMP' },
  { value: 'icmpv6', label: 'ICMPv6' },
] satisfies readonly UiSelectOption[]

const sourceOptions = [
  { value: 'connection', label: 'Fluxos ativos (conntrack)' },
  { value: '', label: 'Combinar as duas fontes' },
  { value: 'firewall_event', label: 'Bloqueios (NFLOG)' },
] satisfies readonly UiSelectOption[]

const directionOptions = [
  { value: '', label: 'Todas' },
  { value: 'outbound', label: 'Saída' },
  { value: 'inbound', label: 'Entrada' },
  { value: 'lateral', label: 'Lateral' },
  { value: 'local', label: 'Local' },
  { value: 'transit', label: 'Trânsito' },
] satisfies readonly UiSelectOption[]

const stateOptions = [
  { value: '', label: 'Todos' },
  { value: 'ESTABLISHED', label: 'ESTABLISHED' },
  { value: 'SYN_SENT', label: 'SYN_SENT' },
  { value: 'SYN_RECV', label: 'SYN_RECV' },
  { value: 'TIME_WAIT', label: 'TIME_WAIT' },
  { value: 'CLOSE_WAIT', label: 'CLOSE_WAIT' },
] satisfies readonly UiSelectOption[]

const timeRangeOptions = [
  { value: 'live', label: 'Ao vivo (conntrack)' },
  { value: '15', label: 'Últimos 15 minutos' },
  { value: '60', label: 'Última 1 hora' },
  { value: '360', label: 'Últimas 6 horas' },
  { value: '1440', label: 'Últimas 24 horas' },
  { value: '10080', label: 'Últimos 7 dias' },
  { value: 'custom', label: 'Data e hora específicas' },
] satisfies readonly UiSelectOption[]

const sortOptions = [
  { value: 'recent', label: 'Mais recentes primeiro' },
  { value: 'oldest', label: 'Mais antigas primeiro' },
  { value: 'bytes', label: 'Maior tráfego' },
  { value: 'rate', label: 'Maior velocidade' },
  { value: 'duration', label: 'Maior duração' },
  { value: 'domain', label: 'Domínio' },
  { value: 'client', label: 'Endpoint local/protegido' },
  { value: 'remote', label: 'Destino remoto' },
] satisfies readonly UiSelectOption[]

const limitOptions = [
  { value: 50, label: '50 linhas' },
  { value: 100, label: '100 linhas' },
  { value: 250, label: '250 linhas' },
  { value: 500, label: '500 linhas' },
] satisfies readonly UiSelectOption[]

const nflogProtoOptions = [
  { value: '', label: 'Todos os protocolos' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'icmp', label: 'ICMP' },
  { value: 'icmpv6', label: 'ICMPv6' },
] satisfies readonly UiSelectOption[]

const nflogActionOptions = [
  { value: '', label: 'Todas as ações' },
  { value: 'drop', label: 'DROP' },
  { value: 'reject', label: 'REJECT' },
  { value: 'accept', label: 'ACCEPT' },
  { value: 'log', label: 'LOG' },
] satisfies readonly UiSelectOption[]

const {
  pageRoot,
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
  toggleLineSeries,
  toggleServiceSeries,
  chartLoading,
  chartError,
  chartPeriodLabel,
  chartStatusLabel,
  chartEmptyMessage,
  serviceEmptyMessage,
  loading,
  filters,
  mode,
  liveEnabled,
  loadError,
  visibleConnections,
  currentPage,
  totalPages,
  connectionPageLinks,
  topPage,
  topPageCount,
  topPageNumbers,
  visibleTopConnections,
  topHasData,
  localConnectionCount,
  stats,
  totalLabel,
  countLabel,
  emptyMessage,
  modePill,
  modeTitle,
  modeDescription,
  clientHeader,
  clientFilterLabel,
  dnsStatus,
  dnsNote,
  showAccountingWarning,
  showFirewallEventWarning,
  firewallEventStatus,
  captureSignals,
  captureUpdatedLabel,
  captureWarning,
  filterPills,
  detailsOpen,
  detailsConnection,
  detailsSubtitle,
  detailsSections,
  blockOpen,
  blockBusy,
  activeBlockKind,
  reliableBlockDomain,
  blockSubtitle,
  toastVisible,
  toastMessage,
  toastType,
  toggleLive,
  toggleLocalConnections,
  toggleDomainOnly,
  goToPage,
  goToTopPage,
  applyFilters,
  clearFilters,
  clearFilter,
  onCustomTimeChange,
  exportConnections,
  openDetails,
  closeDetails,
  openBlock,
  openBlockFromDetails,
  closeBlock,
  confirmBlock,
  loadConnections,
  clientEndpoint,
  remoteEndpoint,
  eventSourceEndpoint,
  eventDestinationEndpoint,
  trafficRate,
  stateLabel,
  directionPresentation,
  dnsSourceLabel,
  hostSourceLabel,
  policyTooltip,
  stateClass,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatRate,
  nflogVisible,
  nflogSearch,
  nflogProto,
  nflogAction,
  filteredNflogEvents,
  nflogCount,
  scanSuspects,
  isScanSuspect,
  toggleNflogVisible,
  clearNflogFilters,
  filterByTopTarget,
  copyText,
  trafficPercent,
} = useConnections()

function setProtocol(value: UiSelectValue) {
  filters.proto = String(value)
}

function setSource(value: UiSelectValue) {
  filters.source = String(value) as typeof filters.source
}

function setDirection(value: UiSelectValue) {
  filters.direction = String(value)
}

function setState(value: UiSelectValue) {
  filters.state = String(value)
}

function setTimeRange(value: UiSelectValue) {
  filters.timeRange = String(value) as ConnectionTimeRange
}

function setSort(value: UiSelectValue) {
  filters.sort = String(value) as ConnectionSort
}

function setLimit(value: UiSelectValue) {
  filters.limit = Number(value)
}

function setCustomFrom(value: string) {
  filters.customFrom = value
  onCustomTimeChange()
}

function setCustomTo(value: string) {
  filters.customTo = value
  onCustomTimeChange()
}

function setNflogProto(value: UiSelectValue) {
  nflogProto.value = String(value)
}

function setNflogAction(value: UiSelectValue) {
  nflogAction.value = String(value)
}

function topTargetLabel(item: ConnectionTopItem): string {
  return item.domain || item.remote_ip || 'Destino desconhecido'
}

function topTargetMeta(item: ConnectionTopItem): string {
  const parts = [
    item.domain ? item.remote_ip : '',
    item.service,
  ].filter(Boolean)
  return parts.join(' · ') || 'Sem metadados adicionais'
}

function topRank(index: number): number {
  return (topPage.value - 1) * 5 + index + 1
}
</script>

<template>
  <div
    id="page-connections"
    ref="pageRoot"
    class="page"
    data-native-view="connections"
  >
    <div class="conn-context-card">
      <div class="conn-context-main">
        <span id="conn-mode-pill" class="pill pill-info">{{ modePill }}</span>
        <div>
          <div id="conn-mode-title" class="conn-context-title">
            {{ modeTitle }}
          </div>
          <div id="conn-mode-desc" class="conn-context-desc">
            {{ modeDescription }}
          </div>
        </div>
      </div>
      <div class="conn-dns-summary">
        <div class="conn-dns-summary-label">Correlação DNS</div>
        <div id="conn-dns-status" class="conn-dns-summary-value">
          {{ dnsStatus }}
        </div>
        <div id="conn-dns-note" class="conn-dns-summary-note">
          {{ dnsNote }}
        </div>
      </div>
    </div>

    <div
      v-if="showAccountingWarning"
      id="conn-accounting-warning"
      class="conn-accounting-warning"
    >
      A contabilidade do conntrack está desativada. As conexões aparecem, mas
      bytes, pacotes e velocidades ficam zerados. Ative
      <span class="num">net.netfilter.nf_conntrack_acct=1</span>; somente novos
      fluxos passam a ter contadores.
    </div>

    <div
      v-if="showFirewallEventWarning"
      id="conn-firewall-events-warning"
      class="conn-accounting-warning conn-firewall-events-warning"
    >
      <strong>Eventos nftables indisponíveis.</strong>
      {{ firewallEventStatus }} As conexões do conntrack continuam funcionando.
    </div>

    <section class="conn-capture-panel" aria-label="Cobertura das fontes de conexão">
      <header class="conn-capture-header">
        <div>
          <span class="conn-capture-kicker">Qualidade da leitura</span>
          <strong>Cobertura da captura</strong>
        </div>
        <time>{{ captureUpdatedLabel }}</time>
      </header>
      <div class="conn-capture-grid">
        <article
          v-for="signal in captureSignals"
          :key="signal.id"
          :class="['conn-capture-signal', `is-${signal.tone}`]"
        >
          <span>{{ signal.label }}</span>
          <strong>{{ signal.value }}</strong>
          <small>{{ signal.detail }}</small>
        </article>
      </div>
      <p v-if="captureWarning" class="conn-capture-warning" role="status">
        {{ captureWarning }}
      </p>
    </section>

    <div class="stats-strip conn-stats-strip">
      <div class="stat-cell">
        <div id="conn-total-label" class="stat-label">{{ totalLabel }}</div>
        <div id="conn-total" class="stat-val">
          {{ stats.total.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Com domínio</div>
        <div id="conn-domain-total" class="stat-val">
          {{ stats.domain.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Bloqueadas</div>
        <div id="conn-blocked-total" class="stat-val conn-blocked-stat">
          {{ stats.blocked.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Eventos firewall</div>
        <div id="conn-firewall-event-total" class="stat-val conn-firewall-stat">
          {{ nflogCount.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Saída</div>
        <div id="conn-outbound" class="stat-val">
          {{ stats.outbound.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Entrada</div>
        <div id="conn-inbound" class="stat-val">
          {{ stats.inbound.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">TCP</div>
        <div id="conn-tcp" class="stat-val">
          {{ stats.tcp.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">UDP</div>
        <div id="conn-udp" class="stat-val">
          {{ stats.udp.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Atualização</div>
        <div class="conn-live-control">
          <UiSwitch
            id="conn-live-toggle"
            :checked="filters.timeRange === 'live' && liveEnabled"
            aria-label="Ativar ou pausar atualização ao vivo"
            @toggle="toggleLive"
          />
          <span id="conn-live-label">
            {{
              filters.timeRange !== 'live'
                ? 'histórico'
                : liveEnabled
                  ? 'ao vivo'
                  : 'pausado'
            }}
          </span>
        </div>
      </div>
    </div>

    <div class="conn-filter-card">
      <div class="conn-filter-grid">
        <div class="conn-filter-search">
          <div class="conn-filter-label">Busca livre</div>
          <input
            id="conn-search"
            v-model="filters.search"
            type="search"
            placeholder="Domínio, IP, serviço, porta ou protocolo..."
          />
        </div>
        <div class="conn-filter-field conn-filter-source">
          <div class="conn-filter-label">Origem dos dados</div>
          <UiSelect
            id="conn-source-filter"
            :model-value="filters.source"
            :options="sourceOptions"
            aria-label="Filtrar conexões ou eventos do firewall"
            @update:model-value="setSource"
          />
        </div>
        <div class="conn-filter-field conn-filter-short">
          <div class="conn-filter-label">Protocolo</div>
          <UiSelect
            id="conn-proto-filter"
            :model-value="filters.proto"
            :options="protocolOptions"
            aria-label="Filtrar por protocolo"
            @update:model-value="setProtocol"
          />
        </div>
        <div class="conn-filter-field conn-filter-short">
          <div class="conn-filter-label">Direção</div>
          <UiSelect
            id="conn-direction-filter"
            :model-value="filters.direction"
            :options="directionOptions"
            aria-label="Filtrar por direção"
            @update:model-value="setDirection"
          />
        </div>
        <div class="conn-filter-field conn-filter-state">
          <div class="conn-filter-label">Estado TCP</div>
          <UiSelect
            id="conn-state-filter"
            :model-value="filters.state"
            :options="stateOptions"
            aria-label="Filtrar por estado TCP"
            @update:model-value="setState"
          />
        </div>
        <div class="conn-filter-field conn-filter-client">
          <div id="conn-client-filter-label" class="conn-filter-label">
            {{ clientFilterLabel }}
          </div>
          <input
            id="conn-src-filter"
            v-model="filters.client"
            type="text"
            placeholder="ex: 192.168.1.54"
          />
        </div>
        <div class="conn-filter-field conn-filter-port">
          <div class="conn-filter-label">Porta de serviço</div>
          <input
            id="conn-dport-filter"
            v-model="filters.remotePort"
            type="text"
            placeholder="ex: 443"
          />
        </div>
        <div class="conn-filter-field conn-filter-period">
          <div class="conn-filter-label">Período</div>
          <UiSelect
            id="conn-time-filter"
            :model-value="filters.timeRange"
            :options="timeRangeOptions"
            aria-label="Selecionar período"
            @update:model-value="setTimeRange"
          />
        </div>
        <div
          v-if="filters.timeRange === 'custom'"
          id="conn-custom-from-wrap"
          class="conn-custom-range visible"
        >
          <div class="conn-filter-label">De</div>
          <UiDateTimePicker
            id="conn-time-from"
            :model-value="filters.customFrom"
            aria-label="Data e hora inicial"
            @update:model-value="setCustomFrom"
          />
        </div>
        <div
          v-if="filters.timeRange === 'custom'"
          id="conn-custom-to-wrap"
          class="conn-custom-range visible"
        >
          <div class="conn-filter-label">Até</div>
          <UiDateTimePicker
            id="conn-time-to"
            :model-value="filters.customTo"
            aria-label="Data e hora final"
            @update:model-value="setCustomTo"
          />
        </div>
        <div class="conn-domain-toggle-wrap">
          <div class="conn-filter-label">Somente identificadas</div>
          <div class="conn-toggle-line">
            <UiSwitch
              id="conn-domain-toggle"
              :checked="filters.domainOnly"
              aria-label="Mostrar somente conexões identificadas por domínio"
              @toggle="toggleDomainOnly"
            />
            <span>com domínio</span>
          </div>
        </div>
        <div class="conn-filter-actions">
          <div class="conn-filter-actions-toggles">
            <button
              id="conn-local-toggle"
              type="button"
              :class="[
                'btn',
                'btn-ghost',
                'conn-local-toggle',
                { 'is-active': filters.showLocal },
              ]"
              :aria-pressed="filters.showLocal ? 'true' : 'false'"
              :title="
                filters.showLocal
                  ? 'Ocultar tráfego loopback e fluxos internos desta máquina'
                  : 'Exibir tráfego loopback e fluxos internos desta máquina'
              "
              @click="toggleLocalConnections"
            >
              <span id="conn-local-toggle-label">
                {{
                  filters.showLocal
                    ? 'Ocultar conexões locais'
                    : 'Mostrar conexões locais'
                }}
              </span>
              <span id="conn-local-count" class="conn-local-count">
                {{ localConnectionCount.toLocaleString('pt-BR') }}
              </span>
            </button>
          </div>
          <div class="conn-filter-actions-main">
            <button type="button" class="btn btn-primary" @click="applyFilters">
              Filtrar
            </button>
            <button type="button" class="btn btn-ghost" @click="clearFilters">
              Limpar
            </button>
            <div class="conn-export-group">
              <button
                type="button"
                class="btn btn-ghost conn-export-btn"
                title="Exportar todas as conexões correspondentes aos filtros ativos"
                @click="exportConnections('all')"
              >
                Exportar CSV
              </button>
              <button
                type="button"
                class="btn btn-ghost conn-export-sub-btn"
                title="Exportar apenas os registros da página atual"
                aria-label="Exportar página atual em CSV"
                @click="exportConnections('page')"
              >
                Pág.
              </button>
            </div>
          </div>
        </div>
      </div>
      <div id="active-filter-pills" class="conn-filter-pills">
        <span
          v-for="pill in filterPills"
          :key="pill.key"
          class="pill conn-filter-pill"
        >
          {{ pill.label }}
          <button
            v-if="pill.removable"
            type="button"
            :aria-label="`Remover filtro ${pill.label}`"
            @click="clearFilter(pill.key)"
          >
            ×
          </button>
        </span>
      </div>
    </div>

    <div
      id="conn-live-chart-wrap"
      class="conn-analytics-section"
      :aria-busy="chartLoading ? 'true' : 'false'"
    >
      <div class="conn-analytics-toolbar">
        <div>
          <div class="conn-analytics-title">Análise das conexões</div>
          <div class="conn-analytics-description">
            Transporte, direção, serviços e destinos seguem os filtros
            aplicados.
          </div>
        </div>
        <div class="conn-analytics-status">
          <span id="conn-chart-fps" class="conn-chart-period">
            {{ chartPeriodLabel }}
          </span>
          <span
            class="conn-tcp-state-summary"
            :title="tcpStateDetail"
          >
            {{ tcpStateSummary }}
          </span>
          <span
            id="conn-live-pill"
            :class="[
              'pill',
              filters.timeRange === 'live' && liveEnabled
                ? 'pill-ok'
                : 'pill-info',
            ]"
          >
            {{ chartStatusLabel }}
          </span>
        </div>
      </div>

      <div class="conn-analytics-grid">
        <article class="card conn-analytics-card">
          <div class="card-header conn-analytics-card-header">
            <span class="card-title">Transporte</span>
            <span class="conn-analytics-card-meta">
              TCP × UDP × ICMP × Outros
            </span>
          </div>
          <div class="conn-analytics-chart-body">
            <canvas
              id="connLiveChart"
              ref="protocolCanvas"
              height="88"
            ></canvas>
            <div
              v-if="chartLoading && !protocolHasData"
              class="conn-chart-state"
              role="status"
            >
              <span class="conn-chart-spinner" aria-hidden="true"></span>
              Agregando…
            </div>
            <div
              v-else-if="!protocolHasData"
              class="conn-chart-state"
              role="status"
            >
              {{ chartEmptyMessage }}
            </div>
          </div>
          <div
            class="conn-chart-legend conn-analytics-line-legend"
            aria-label="Séries de protocolos"
          >
            <button
              v-for="item in protocolLegend"
              :key="item.key"
              type="button"
              :class="[
                'conn-chart-legend-item',
                'conn-chart-legend-toggle',
                { 'is-hidden': !item.visible },
              ]"
              :aria-pressed="item.visible ? 'true' : 'false'"
              :title="
                item.visible
                  ? `Ocultar série ${item.label}`
                  : `Mostrar série ${item.label}`
              "
              @click="toggleLineSeries('protocol', item.key)"
            >
              <span
                class="conn-chart-legend-dot"
                :style="{
                  backgroundColor: item.color,
                  color: item.color,
                }"
              ></span>
              <span>{{ item.label }}</span>
              <strong class="num">
                {{ item.value.toLocaleString('pt-BR') }}
              </strong>
            </button>
          </div>
        </article>

        <article class="card conn-analytics-card">
          <div class="card-header conn-analytics-card-header">
            <span class="card-title">Direção</span>
            <span class="conn-analytics-card-meta">
              Entrada × Saída × Outras
            </span>
          </div>
          <div class="conn-analytics-chart-body">
            <canvas
              id="connDirectionChart"
              ref="directionCanvas"
              height="88"
            ></canvas>
            <div
              v-if="chartLoading && !directionHasData"
              class="conn-chart-state"
              role="status"
            >
              <span class="conn-chart-spinner" aria-hidden="true"></span>
              Agregando…
            </div>
            <div
              v-else-if="!directionHasData"
              class="conn-chart-state"
              role="status"
            >
              {{ chartEmptyMessage }}
            </div>
          </div>
          <div
            class="conn-chart-legend conn-analytics-line-legend"
            aria-label="Séries de direção"
          >
            <button
              v-for="item in directionLegend"
              :key="item.key"
              type="button"
              :class="[
                'conn-chart-legend-item',
                'conn-chart-legend-toggle',
                { 'is-hidden': !item.visible },
              ]"
              :aria-pressed="item.visible ? 'true' : 'false'"
              :title="
                item.visible
                  ? `Ocultar série ${item.label}`
                  : `Mostrar série ${item.label}`
              "
              @click="toggleLineSeries('direction', item.key)"
            >
              <span
                class="conn-chart-legend-dot"
                :style="{
                  backgroundColor: item.color,
                  color: item.color,
                }"
              ></span>
              <span>{{ item.label }}</span>
              <strong class="num">
                {{ item.value.toLocaleString('pt-BR') }}
              </strong>
            </button>
          </div>
        </article>

        <article class="card conn-analytics-card">
          <div class="card-header conn-analytics-card-header">
            <span class="card-title">Serviços de rede</span>
            <span class="conn-analytics-card-meta">
              estimado por protocolo/porta
            </span>
          </div>
          <div class="conn-state-analytics-body">
            <div class="conn-state-chart-wrap">
              <canvas
                id="connServiceChart"
                ref="serviceCanvas"
                height="112"
              ></canvas>
              <div v-if="serviceHasData" class="conn-state-chart-total">
                <strong class="num">
                  {{ serviceTotal.toLocaleString('pt-BR') }}
                </strong>
                <span>FLUXOS</span>
              </div>
              <div
                v-else-if="chartLoading"
                class="conn-chart-state"
                role="status"
              >
                <span class="conn-chart-spinner" aria-hidden="true"></span>
              </div>
              <div
                v-else
                class="conn-chart-state"
                role="status"
              >
                {{ serviceEmptyMessage }}
              </div>
            </div>
            <div
              class="conn-state-legend"
              aria-label="Serviços de rede observados"
            >
              <button
                v-for="item in serviceLegend"
                :key="item.key"
                type="button"
                :class="[
                  'conn-chart-legend-item',
                  'conn-chart-legend-toggle',
                  { 'is-hidden': !item.visible },
                ]"
                :aria-pressed="item.visible ? 'true' : 'false'"
                :title="
                  item.visible
                    ? `Ocultar serviço ${item.label}`
                    : `Mostrar serviço ${item.label}`
                "
                @click="toggleServiceSeries(item.key)"
              >
                <span
                  class="conn-chart-legend-dot"
                  :style="{
                    backgroundColor: item.color,
                    color: item.color,
                  }"
                ></span>
                <span>{{ item.label }}</span>
                <strong class="num">
                  {{ item.value.toLocaleString('pt-BR') }}
                </strong>
              </button>
            </div>
          </div>
        </article>

        <article class="card conn-analytics-card conn-top-card">
          <div class="card-header conn-analytics-card-header">
            <span class="card-title">Top Conexões</span>
            <span class="conn-analytics-card-meta">
              {{ filters.timeRange === 'live' ? 'Ativas' : 'No período' }}
            </span>
          </div>
          <div class="conn-top-list">
            <div
              v-if="chartLoading && !topHasData"
              class="conn-top-empty"
              role="status"
            >
              <span class="conn-chart-spinner" aria-hidden="true"></span>
              Agregando destinos…
            </div>
            <div
              v-else-if="!topHasData"
              class="conn-top-empty"
              role="status"
            >
              Nenhum destino corresponde à seleção.
            </div>
            <div
              v-for="(item, index) in visibleTopConnections"
              v-else
              :key="`${item.domain || item.remote_ip}-${topRank(index)}`"
              class="conn-top-row conn-top-row-interactive"
              role="button"
              tabindex="0"
              :title="`Clique para filtrar conexões de ${topTargetLabel(item)}`"
              @click="filterByTopTarget(item)"
              @keydown.enter="filterByTopTarget(item)"
              @keydown.space.prevent="filterByTopTarget(item)"
            >
              <span class="conn-top-rank num">{{ topRank(index) }}</span>
              <div class="conn-top-target">
                <div
                  class="conn-top-target-name"
                  :title="topTargetLabel(item)"
                >
                  {{ topTargetLabel(item) }}
                </div>
                <div
                  class="conn-top-target-meta"
                  :title="topTargetMeta(item)"
                >
                  {{ topTargetMeta(item) }}
                </div>
              </div>
              <div class="conn-top-metric">
                <strong class="num">
                  {{ item.count.toLocaleString('pt-BR') }}
                </strong>
                <span>conexões</span>
              </div>
              <div class="conn-top-bytes">
                <strong class="num">{{ formatBytes(item.bytes) }}</strong>
                <span>tráfego</span>
              </div>
              <span class="conn-top-filter-hint" aria-hidden="true">Filtrar</span>
            </div>
          </div>
          <nav
            v-if="topPageCount > 1"
            class="conn-top-pagination"
            aria-label="Páginas de Top Conexões"
          >
            <button
              v-for="page in topPageNumbers"
              :key="page"
              type="button"
              :class="{ active: topPage === page }"
              :aria-label="`Página ${page} de Top Conexões`"
              :aria-current="topPage === page ? 'page' : undefined"
              @click="goToTopPage(page)"
            >
              {{ page }}
            </button>
          </nav>
        </article>
      </div>

      <div
        v-if="chartError"
        class="conn-chart-inline-error"
        role="alert"
      >
        <span>{{ chartError }}</span>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          @click="loadConnections"
        >
          Tentar novamente
        </button>
      </div>
    </div>

    <div v-if="loadError" id="conn-error-banner" class="conn-error-banner">
      <strong>Erro ao carregar conexões:</strong>
      <span id="conn-error-msg">{{ loadError }}</span>
      <div class="conn-error-help">
        Verifique o serviço <code>secentral-netdaemon</code>, as permissões do
        socket e o módulo <code>nf_conntrack</code>.
      </div>
      <button
        type="button"
        class="btn btn-ghost conn-retry-button"
        :disabled="loading"
        @click="loadConnections"
      >
        {{ loading ? 'Tentando...' : 'Tentar novamente' }}
      </button>
    </div>

    <div class="card card-body-0 conn-table-card">
      <div class="conn-table-toolbar">
        <span id="conn-count-label">{{ countLabel }}</span>
        <div class="conn-table-controls">
          <UiSelect
            id="conn-sort"
            class="conn-sort-select"
            :model-value="filters.sort"
            :options="sortOptions"
            compact
            aria-label="Ordenar conexões"
            @update:model-value="setSort"
          />
          <UiSelect
            id="conn-limit"
            class="conn-limit-select"
            :model-value="filters.limit"
            :options="limitOptions"
            compact
            aria-label="Quantidade de conexões por página"
            @update:model-value="setLimit"
          />
        </div>
      </div>
      <div class="conn-table-scroll">
        <table class="tbl conn-table">
          <thead>
            <tr>
              <th>Protocolo</th>
              <th>Fluxo</th>
			  <th id="conn-client-head">
				{{
				  filters.source === 'firewall_event'
					? 'Origem observada'
					: clientHeader
				}}
			  </th>
			  <th>
				{{
				  filters.source === 'firewall_event'
					? 'Destino observado'
					: 'Destino remoto'
				}}
			  </th>
              <th>Identidade / serviço</th>
              <th>Estado</th>
              <th>Tráfego</th>
              <th>Horário</th>
              <th>Duração</th>
              <th class="conn-actions-head">Ações</th>
            </tr>
          </thead>
          <tbody id="conn-body">
            <tr v-if="!visibleConnections.length">
              <td colspan="10" class="conn-empty-cell">
                {{ loading ? 'Carregando conexões...' : emptyMessage }}
              </td>
            </tr>
            <tr
              v-for="connection in visibleConnections"
              v-else
              :key="connection.id"
              :class="{
                'conn-row-nat': connection.nat,
                'conn-row-firewall-event':
                  connection.record_type === 'firewall_event',
                'conn-row-blocked':
                  connection.policy_status.toLowerCase() === 'blocked',
              }"
            >
              <td>
                <span class="proto">
                  {{ connection.protocol.toUpperCase() }}
                </span>
                <div v-if="connection.nat" class="conn-endpoint-sub">NAT</div>
                <div
                  v-if="connection.record_type === 'firewall_event'"
                  class="conn-event-source-badge"
                >
                  NFTABLES
                </div>
              </td>
              <td>
                <span
                  :class="['conn-direction', connection.direction || 'unknown']"
                >
                  <span>
                    {{ directionPresentation(connection.direction)[0] }}
                  </span>
                  {{ directionPresentation(connection.direction)[1] }}
                </span>
              </td>
              <td>
                <div class="conn-endpoint-main conn-endpoint-copyable">
				  <span>
				    {{
					  (connection.record_type === 'firewall_event'
					    ? eventSourceEndpoint(connection)
					    : clientEndpoint(connection)) || '—'
				    }}
				  </span>
                  <button
                    v-if="(connection.record_type === 'firewall_event' ? eventSourceEndpoint(connection) : clientEndpoint(connection)) && (connection.record_type === 'firewall_event' ? eventSourceEndpoint(connection) : clientEndpoint(connection)) !== '—'"
                    type="button"
                    class="conn-copy-btn"
                    title="Copiar endereço"
                    aria-label="Copiar endereço"
                    @click.stop="copyText(connection.record_type === 'firewall_event' ? eventSourceEndpoint(connection) : clientEndpoint(connection), 'Origem')"
                  >
                    <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 3H3a1 1 0 0 0-1 1v8"/></svg>
                  </button>
                </div>
                <div class="conn-endpoint-sub">
                  {{
                    connection.record_type === 'firewall_event'
					  ? 'origem observada pelo nftables'
                      : mode === 'gateway'
                      ? 'endpoint sob proteção na LAN'
                      : 'este equipamento'
                  }}
                </div>
              </td>
              <td>
                <div class="conn-endpoint-main conn-endpoint-copyable">
				  <span>
				    {{
					  (connection.record_type === 'firewall_event'
					    ? eventDestinationEndpoint(connection)
					    : remoteEndpoint(connection)) || '—'
				    }}
				  </span>
                  <button
                    v-if="(connection.record_type === 'firewall_event' ? eventDestinationEndpoint(connection) : remoteEndpoint(connection)) && (connection.record_type === 'firewall_event' ? eventDestinationEndpoint(connection) : remoteEndpoint(connection)) !== '—'"
                    type="button"
                    class="conn-copy-btn"
                    title="Copiar endereço"
                    aria-label="Copiar endereço"
                    @click.stop="copyText(connection.record_type === 'firewall_event' ? eventDestinationEndpoint(connection) : remoteEndpoint(connection), 'Destino')"
                  >
                    <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 3H3a1 1 0 0 0-1 1v8"/></svg>
                  </button>
                </div>
				<div
				  v-if="connection.record_type === 'firewall_event'"
				  class="conn-endpoint-sub"
				>
				  destino do pacote bloqueado
				</div>
              </td>
              <td>
                <template v-if="connection.record_type === 'firewall_event'">
                  <div class="conn-event-label">
                    {{ connection.event_label }}
                  </div>
                  <div class="conn-domain-meta">
                    <span class="conn-policy-badge">
                      {{ connection.event_action.toUpperCase() }}
                    </span>
                    <span class="conn-service">
                      {{
                        connection.event_rule_name ||
                        connection.event_rule_id ||
                        'Política nftables'
                      }}
                    </span>
                  </div>
                </template>
                <div
                  v-else
                  :class="[
                    'conn-domain-main',
                    { empty: !connection.domain && !connection.remote_host },
                  ]"
                  :title="connection.domain || connection.remote_host"
                >
                  {{
                    connection.domain ||
                    connection.remote_host ||
                    'Sem identidade associada'
                  }}
                </div>
                <div
                  v-if="connection.record_type !== 'firewall_event'"
                  class="conn-domain-meta"
                >
                  <span
                    v-if="
                      connection.policy_status.toLowerCase() === 'blocked'
                    "
                    class="conn-policy-badge"
                    :title="policyTooltip(connection)"
                  >
                    Bloqueado
                  </span>
                  <span
                    v-if="connection.domain || connection.remote_host"
                    :class="[
                      'conn-confidence',
                      (connection.domain
                        ? connection.dns_confidence || 'medium'
                        : connection.remote_host_confidence || 'low'
                      ).toLowerCase(),
                    ]"
                    :title="`Origem: ${
                      connection.domain
                        ? dnsSourceLabel(connection)
                        : hostSourceLabel(connection)
                    }`"
                  >
                    {{
                      connection.domain
                        ? connection.dns_confidence || 'medium'
                        : connection.remote_host_confidence || 'low'
                    }}
                  </span>
                  <span class="conn-service">
                    {{
                      [
                        connection.service,
                        connection.domain
                          ? dnsSourceLabel(connection)
                          : connection.remote_host
                            ? hostSourceLabel(connection)
                            : '',
                      ]
                        .filter(Boolean)
                        .join(' · ') || 'Serviço não identificado'
                    }}
                  </span>
                </div>
              </td>
              <td>
                <span
                  :class="[
                    'conn-state',
                    stateClass(connection),
                    { 'conn-state-empty': stateLabel(connection) === '—' },
                  ]"
                >
                  {{ stateLabel(connection) }}
                </span>
              </td>
              <td>
                <div
                  v-if="connection.record_type === 'firewall_event'"
                  class="conn-traffic-main conn-event-occurrences"
                >
                  {{ connection.event_count.toLocaleString('pt-BR') }}
                  ocorrência(s)
                </div>
                <div v-else class="conn-traffic-main">
                  <div class="conn-traffic-values">
                    ↑ {{ formatBytes(connection.bytes_up) }} · ↓
                    {{ formatBytes(connection.bytes_dn) }}
                  </div>
                  <div class="conn-traffic-meter-track" :title="`Volume: ${trafficPercent(connection)}% relativo ao pico exibido`">
                    <div class="conn-traffic-meter-fill" :style="{ width: `${trafficPercent(connection)}%` }"></div>
                  </div>
                </div>
                <div class="conn-traffic-rate">
                  {{
                    connection.record_type === 'firewall_event'
                      ? formatBytes(connection.event_bytes) + ' observados'
                      : filters.timeRange === 'live'
                      ? formatRate(trafficRate(connection))
                      : 'fluxo encerrado'
                  }}
                </div>
              </td>
              <td>
                <div class="conn-time-main">
                  {{ formatDateTime(connection.first_seen) }}
                </div>
                <div class="conn-time-sub">
                  última observação
                  {{
                    formatDateTime(
                      connection.last_seen || connection.first_seen,
                    )
                  }}
                </div>
              </td>
              <td>
                <div class="conn-duration-main">
                  {{ formatDuration(connection.duration_seconds) }}
                </div>
                <div class="conn-duration-sub">
                  {{
                    connection.record_type === 'firewall_event'
                      ? 'janela agregada'
                      : filters.timeRange === 'live'
                      ? 'em observação'
                      : 'encerrada'
                  }}
                </div>
              </td>
              <td>
                <div class="conn-row-actions">
                  <button
                    v-if="connection.record_type !== 'firewall_event'"
                    type="button"
                    class="btn btn-ghost btn-xs"
                    @click="openDetails(connection)"
                  >
                    Detalhes
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger btn-xs"
                    @click="openBlock(connection)"
                  >
                    Bloquear
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <nav
        v-if="totalPages > 1"
        class="conn-table-pagination"
        aria-label="Páginas da tabela de conexões"
      >
        <span class="conn-table-page-summary">
          Página {{ currentPage.toLocaleString('pt-BR') }} de
          {{ totalPages.toLocaleString('pt-BR') }}
        </span>
        <div class="conn-table-page-buttons">
          <button
            type="button"
            class="conn-page-button conn-page-edge"
            :disabled="currentPage === 1"
            aria-label="Primeira página"
            title="Primeira página"
            @click="goToPage(1)"
          >
            «
          </button>
          <button
            type="button"
            class="conn-page-button"
            :disabled="currentPage === 1"
            aria-label="Página anterior"
            title="Página anterior"
            @click="goToPage(currentPage - 1)"
          >
            ‹
          </button>
          <template
            v-for="link in connectionPageLinks"
            :key="link.key"
          >
            <span v-if="!link.page" class="conn-page-gap">
              {{ link.label }}
            </span>
            <button
              v-else
              type="button"
              :class="[
                'conn-page-button',
                { active: link.active },
              ]"
              :aria-label="`Página ${link.page}`"
              :aria-current="link.active ? 'page' : undefined"
              @click="goToPage(link.page)"
            >
              {{ link.label }}
            </button>
          </template>
          <button
            type="button"
            class="conn-page-button"
            :disabled="currentPage === totalPages"
            aria-label="Próxima página"
            title="Próxima página"
            @click="goToPage(currentPage + 1)"
          >
            ›
          </button>
          <button
            type="button"
            class="conn-page-button conn-page-edge"
            :disabled="currentPage === totalPages"
            aria-label="Última página"
            title="Última página"
            @click="goToPage(totalPages)"
          >
            Última
          </button>
        </div>
      </nav>
    </div>

    <!-- ═════════════════════════════════════════════════════════════
         NFLOG — Registros NFLOG do firewall (seção separada)
    ════════════════════════════════════════════════════════════ -->
    <div
      id="conn-nflog-section"
      class="conn-nflog-section"
    >
      <!-- Header / toggle button -->
      <div class="conn-nflog-header">
        <div class="conn-nflog-header-info">
          <span class="conn-nflog-kicker">Observabilidade de rede</span>
          <strong class="conn-nflog-title">Registros NFLOG</strong>
          <span class="conn-nflog-desc">
            Pacotes bloqueados ou rejeitados pelo nftables, preservados sem
            payload. Úteis para investigar reconhecimento e ataques de entrada.
          </span>
        </div>
        <div class="conn-nflog-header-actions">
          <span
            v-if="scanSuspects.size > 0"
            class="pill pill-danger conn-scan-alert-pill"
            :title="`${scanSuspects.size} endereço(s) IP realizaram múltiplas tentativas em portas distintas (Port Scan / Reconhecimento)`"
          >
            ⚠️ {{ scanSuspects.size }} suspeita(s) de varredura
          </span>
          <span class="pill pill-gray">
            {{ nflogCount.toLocaleString('pt-BR') }} ocorrência(s)
          </span>
          <button
            id="conn-nflog-toggle"
            type="button"
            :class="[
              'btn',
              'btn-ghost',
              'conn-nflog-toggle',
              { 'is-active': nflogVisible },
            ]"
            :aria-pressed="nflogVisible ? 'true' : 'false'"
            :title="
              nflogVisible
                ? 'Ocultar registros NFLOG'
                : 'Mostrar registros NFLOG'
            "
            @click="toggleNflogVisible"
          >
            {{ nflogVisible ? 'Ocultar registros' : 'Mostrar registros' }}
            <span class="conn-nflog-count">
              {{ filteredNflogEvents.length.toLocaleString('pt-BR') }}
            </span>
          </button>
        </div>
      </div>

      <!-- Filters + table (only when visible) -->
      <div v-if="nflogVisible" class="conn-nflog-body">
        <!-- Toolbar -->
        <div class="toolbar conn-nflog-toolbar">
          <input
            id="conn-nflog-search"
            v-model="nflogSearch"
            type="search"
            placeholder="IP, porta, regra, cadeia, interface..."
            aria-label="Filtrar registros NFLOG"
          />
          <UiSelect
            id="conn-nflog-proto"
            :model-value="nflogProto"
            :options="nflogProtoOptions"
            compact
            aria-label="Filtrar por protocolo NFLOG"
            @update:model-value="setNflogProto"
          />
          <UiSelect
            id="conn-nflog-action"
            :model-value="nflogAction"
            :options="nflogActionOptions"
            compact
            aria-label="Filtrar por ação NFLOG"
            @update:model-value="setNflogAction"
          />
          <span class="pill pill-gray">
            {{ filteredNflogEvents.length.toLocaleString('pt-BR') }} registros
          </span>
          <button
            type="button"
            class="btn btn-ghost"
            @click="clearNflogFilters"
          >
            Limpar filtros
          </button>
        </div>

        <!-- Table -->
        <div class="card card-body-0 conn-nflog-card">
          <div class="conn-table-scroll">
            <table class="tbl conn-nflog-table">
              <thead>
                <tr>
                  <th>Protocolo</th>
                  <th>Ação</th>
                  <th>Origem</th>
                  <th>Destino</th>
                  <th>Regra / cadeia</th>
                  <th>Interface</th>
                  <th>Ocorrências</th>
                  <th>Primeira / última</th>
                  <th class="conn-actions-head">Ações</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="!filteredNflogEvents.length">
                  <td colspan="9" class="conn-empty-cell">
                    {{
                      nflogCount > 0
                        ? 'Nenhum registro NFLOG corresponde ao filtro.'
                        : loading
                          ? 'Carregando...'
                          : 'Nenhum registro NFLOG disponível. Verifique se o coletor está ativo.'
                    }}
                  </td>
                </tr>
                <tr
                  v-for="event in filteredNflogEvents"
                  :key="`nflog-${event.id}`"
                  :class="{
                    'conn-row-blocked': event.event_action.toLowerCase() === 'drop' || event.event_action.toLowerCase() === 'reject',
                  }"
                >
                  <td>
                    <span class="proto">
                      {{ event.protocol.toUpperCase() }}
                    </span>
                  </td>
                  <td>
                    <span
                      :class="[
                        'conn-nflog-action-badge',
                        `action-${event.event_action.toLowerCase()}`,
                      ]"
                    >
                      {{ event.event_action.toUpperCase() }}
                    </span>
                  </td>
                  <td>
                    <div class="conn-endpoint-main conn-endpoint-copyable">
                      <span>{{ eventSourceEndpoint(event) || '—' }}</span>
                      <button
                        v-if="eventSourceEndpoint(event) && eventSourceEndpoint(event) !== '—'"
                        type="button"
                        class="conn-copy-btn"
                        title="Copiar IP de origem"
                        aria-label="Copiar IP de origem"
                        @click.stop="copyText(eventSourceEndpoint(event), 'Origem')"
                      >
                        <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 3H3a1 1 0 0 0-1 1v8"/></svg>
                      </button>
                    </div>
                    <span
                      v-if="isScanSuspect(event)"
                      class="conn-nflog-scan-badge"
                      title="Múltiplas tentativas em portas distintas detectadas (Port Scan / Reconhecimento)"
                    >
                      ⚠️ Varredura
                    </span>
                    <div
                      v-if="event.event_input_interface"
                      class="conn-endpoint-sub"
                    >
                      {{ event.event_input_interface }}
                    </div>
                  </td>
                  <td>
                    <div class="conn-endpoint-main conn-endpoint-copyable">
                      <span>{{ eventDestinationEndpoint(event) || '—' }}</span>
                      <button
                        v-if="eventDestinationEndpoint(event) && eventDestinationEndpoint(event) !== '—'"
                        type="button"
                        class="conn-copy-btn"
                        title="Copiar destino"
                        aria-label="Copiar destino"
                        @click.stop="copyText(eventDestinationEndpoint(event), 'Destino')"
                      >
                        <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 3H3a1 1 0 0 0-1 1v8"/></svg>
                      </button>
                    </div>
                    <div
                      v-if="event.event_output_interface"
                      class="conn-endpoint-sub"
                    >
                      {{ event.event_output_interface }}
                    </div>
                  </td>
                  <td>
                    <div>{{ event.event_rule_name || event.event_rule_id || 'Política padrão' }}</div>
                    <div class="conn-endpoint-sub">{{ event.event_chain || '—' }}</div>
                  </td>
                  <td class="conn-endpoint-sub">
                    {{
                      [
                        event.event_input_interface,
                        event.event_output_interface,
                      ]
                        .filter(Boolean)
                        .join(' → ') || '—'
                    }}
                  </td>
                  <td class="num">
                    {{ event.event_count.toLocaleString('pt-BR') }}
                    <div class="conn-endpoint-sub">
                      {{ formatBytes(event.event_bytes) }}
                    </div>
                  </td>
                  <td>
                    <div>{{ formatDateTime(event.first_seen) }}</div>
                    <div class="conn-endpoint-sub">
                      {{ formatDateTime(event.last_seen || event.first_seen) }}
                    </div>
                  </td>
                  <td>
                    <div class="conn-row-actions">
                      <button
                        type="button"
                        class="btn btn-danger btn-xs"
                        title="Criar regra de bloqueio para este IP"
                        @click="openBlock(event)"
                      >
                        Bloquear
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

    <div
      id="conn-details-modal"
      :class="['modal-bg', { show: detailsOpen }]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="conn-details-title"
      @click.self="closeDetails"
    >
      <div class="modal conn-details-modal">
        <div class="conn-details-header">
          <div>
            <div
              id="conn-details-title"
              class="modal-title conn-modal-title"
            >
			  {{
				detailsConnection?.record_type === 'firewall_event'
				  ? 'Detalhes do evento nftables'
				  : 'Detalhes da conexão'
			  }}
            </div>
            <div id="conn-details-subtitle" class="conn-details-subtitle">
              {{ detailsSubtitle }}
            </div>
          </div>
          <button
            type="button"
            class="modal-close"
            aria-label="Fechar detalhes"
            @click="closeDetails"
          >
            ×
          </button>
        </div>
        <div id="conn-details-body" class="conn-details-body">
          <div
            v-for="section in detailsSections"
            :key="section.title"
            class="conn-detail-section"
          >
            <div class="conn-detail-section-title">{{ section.title }}</div>
            <div class="conn-detail-grid">
              <div
                v-for="item in section.items"
                :key="`${section.title}-${item.label}`"
                class="conn-detail-item"
              >
                <div class="conn-detail-key">{{ item.label }}</div>
                <div
                  :class="['conn-detail-value', { mono: item.mono }]"
                >
                  {{ item.value || '—' }}
                </div>
              </div>
            </div>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" @click="closeDetails">
            Fechar
          </button>
          <button
            id="conn-details-block-btn"
            v-if="detailsConnection?.record_type !== 'firewall_event'"
            type="button"
            class="btn btn-danger"
            :disabled="!detailsConnection"
            @click="openBlockFromDetails"
          >
            Criar regra de bloqueio
          </button>
        </div>
      </div>
    </div>

    <div
      id="conn-block-modal"
      :class="['modal-bg', { show: blockOpen }]"
      :data-busy="blockBusy ? 'true' : 'false'"
      :aria-busy="blockBusy ? 'true' : 'false'"
      role="dialog"
      aria-modal="true"
      aria-labelledby="conn-block-title"
      @click.self="closeBlock"
    >
      <div class="modal conn-block-modal">
        <div class="conn-details-header">
          <div>
            <div id="conn-block-title" class="modal-title conn-modal-title">
              Bloquear destino
            </div>
            <div id="conn-block-subtitle" class="conn-details-subtitle">
              {{ blockSubtitle }}
            </div>
          </div>
          <button
            type="button"
            class="modal-close conn-block-dismiss"
            aria-label="Fechar bloqueio"
            :disabled="blockBusy"
            @click="closeBlock"
          >
            ×
          </button>
        </div>
        <div
          id="conn-block-progress"
          class="conn-block-progress"
          role="status"
          aria-live="polite"
        >
          <span class="conn-block-progress-dot"></span>
          <span>
            Aplicando a política e atualizando a proteção. Em equipamentos
            mais lentos isso pode levar alguns segundos.
          </span>
        </div>
        <div class="conn-block-options">
          <div
            v-show="reliableBlockDomain"
            id="conn-block-dns-option"
            class="conn-block-option"
          >
            <div class="conn-block-option-title">Bloquear domínio no DNS</div>
            <div class="conn-block-option-desc">
              Cria uma regra manual RPZ. É a opção recomendada para serviços
              que alternam entre vários endereços IP.
            </div>
            <button
              type="button"
              :class="[
                'btn',
                'btn-danger',
                'conn-block-action',
                { 'is-loading': activeBlockKind === 'dns' },
              ]"
              :disabled="blockBusy"
              @click="confirmBlock('dns')"
            >
              {{
                activeBlockKind === 'dns'
                  ? 'Aplicando...'
                  : 'Bloquear domínio'
              }}
            </button>
          </div>
          <div class="conn-block-option">
            <div class="conn-block-option-title">Bloquear endereço IP</div>
            <div class="conn-block-option-desc">
              Cria e aplica uma regra de firewall para o IP atual, em todos os
              protocolos e portas. No modo Gateway, vale para toda a rede
              protegida. Outros IPs do mesmo serviço continuarão possíveis.
            </div>
            <button
              type="button"
              :class="[
                'btn',
                'btn-danger',
                'conn-block-action',
                { 'is-loading': activeBlockKind === 'ip' },
              ]"
              :disabled="blockBusy"
              @click="confirmBlock('ip')"
            >
              {{
                activeBlockKind === 'ip'
                  ? 'Aplicando...'
                  : 'Bloquear IP atual'
              }}
            </button>
          </div>
          <div class="conn-block-option">
            <div class="conn-block-option-title">
              Bloquear apenas este fluxo
            </div>
            <div class="conn-block-option-desc">
              Bloqueia o IP, protocolo e porta exibidos nesta linha. É a opção
              mais restrita e pode não impedir que o serviço use TCP, QUIC ou
              outro endereço.
            </div>
            <button
              type="button"
              :class="[
                'btn',
                'conn-block-action',
                { 'is-loading': activeBlockKind === 'flow' },
              ]"
              :disabled="blockBusy"
              @click="confirmBlock('flow')"
            >
              {{
                activeBlockKind === 'flow'
                  ? 'Aplicando...'
                  : 'Bloquear fluxo'
              }}
            </button>
          </div>
        </div>
        <div class="modal-footer">
          <button
            type="button"
            class="btn btn-ghost conn-block-dismiss"
            :disabled="blockBusy"
            @click="closeBlock"
          >
            Cancelar
          </button>
        </div>
      </div>
    </div>

    <div
      :class="['toast', toastType, { show: toastVisible }]"
      role="status"
      aria-live="polite"
    >
      {{ toastMessage }}
    </div>
  </div>
</template>

<style scoped src="./connections.css"></style>
