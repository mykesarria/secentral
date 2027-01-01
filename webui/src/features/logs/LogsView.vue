<script setup lang="ts">
import { computed } from 'vue'

import UiSelect from '@/shared/ui/UiSelect.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'

import type { AuditEvent, AuditQuery, AuditServiceStatus } from './types'
import {
  auditDateTime,
  auditRelativeTime,
  useLogs,
} from './useLogs'
import { auditEventPresentation } from './auditPresentation'
import './logs.css'

const sourceOptions = [
  { value: 'all', label: 'Todas as fontes' },
  { value: 'panel', label: 'Ações do painel' },
  { value: 'journal', label: 'Journal dos serviços' },
] satisfies readonly UiSelectOption[]

const serviceOptions = [
  { value: 'all', label: 'Todos os serviços' },
  { value: 'manager', label: 'SECENTRAL Manager' },
  { value: 'netdaemon', label: 'Net-Daemon' },
  { value: 'nftables', label: 'nftables' },
  { value: 'suricata', label: 'Suricata IDS/IPS' },
  { value: 'unbound', label: 'Unbound DNS' },
  { value: 'dhcp', label: 'DHCP Server' },
] satisfies readonly UiSelectOption[]

const levelOptions = [
  { value: 'all', label: 'Todos os níveis' },
  { value: 'error', label: 'Erros' },
  { value: 'warning', label: 'Avisos' },
  { value: 'info', label: 'Informações' },
  { value: 'debug', label: 'Depuração' },
] satisfies readonly UiSelectOption[]

const periodOptions = [
  { value: 60, label: 'Última hora' },
  { value: 360, label: 'Últimas 6 horas' },
  { value: 1440, label: 'Últimas 24 horas' },
  { value: 4320, label: 'Últimos 3 dias' },
  { value: 10080, label: 'Últimos 7 dias' },
] satisfies readonly UiSelectOption[]

const limitOptions = [
  { value: 100, label: '100 eventos' },
  { value: 200, label: '200 eventos' },
  { value: 500, label: '500 eventos' },
] satisfies readonly UiSelectOption[]

const levelLabels: Record<AuditEvent['level'], string> = {
  error: 'ERRO', warning: 'AVISO', info: 'INFO', debug: 'DEBUG',
}

const sourceLabels: Record<AuditEvent['source'], string> = {
  panel: 'Painel', journal: 'Journal',
}

const serviceLabels: Record<string, string> = {
  manager: 'Manager', netdaemon: 'Net-Daemon', nftables: 'nftables',
  suricata: 'Suricata', unbound: 'Unbound', dhcp: 'DHCP', system: 'Sistema',
}

const outcomeLabels: Record<string, string> = {
  success: 'Sucesso', denied: 'Negado', failure: 'Falha',
}

const sourceNames: Record<string, string> = {
  panel: 'Painel', journal: 'Journal', services: 'Serviços', integrity: 'Integridade',
}

const {
  overview,
  loaded,
  loading,
  error,
  paused,
  sourceFilter,
  serviceFilter,
  levelFilter,
  periodFilter,
  limitFilter,
  search,
  sourceWarnings,
  refresh,
  toggleLogPause,
  clearLogs,
  toggleExpanded,
  isExpanded,
  exportCSV,
  exporting,
} = useLogs()

const timelineEvents = computed(() => overview.value.events.map((event) => ({
  event,
  presentation: auditEventPresentation(event),
})))

function setSource(value: UiSelectValue) {
  sourceFilter.value = value as AuditQuery['source']
}

function setService(value: UiSelectValue) {
  serviceFilter.value = value as AuditQuery['service']
}

function setLevel(value: UiSelectValue) {
  levelFilter.value = value as AuditQuery['level']
}

function setPeriod(value: UiSelectValue) {
  periodFilter.value = Number(value)
}

function setLimit(value: UiSelectValue) {
  limitFilter.value = Number(value)
}

function serviceStateLabel(service: AuditServiceStatus) {
  if (service.status === 'active') return service.subState === 'exited' ? 'Aplicado' : 'Ativo'
  if (service.status === 'failed') return 'Falhou'
  if (service.status === 'inactive') return 'Inativo'
  return 'Desconhecido'
}

</script>

<template>
  <div
    id="page-logs"
    class="page active"
    data-native-view="logs"
    data-feature-status="completed"
  >
    <section class="audit-hero" aria-labelledby="audit-heading">
      <div class="audit-hero-signal" aria-hidden="true"><span></span></div>
      <div class="audit-hero-copy">
        <span class="audit-eyebrow">CONTROLE · RASTREABILIDADE · SAÚDE</span>
        <h2 id="audit-heading">Auditoria operacional</h2>
        <p>Ações administrativas, eventos dos serviços e estado atual em uma linha do tempo correlacionada.</p>
      </div>
      <div class="audit-hero-sources" aria-label="Disponibilidade das fontes">
        <span :class="['audit-source-chip', { unavailable: !overview.sources.panel.available }]">
          <i></i> Painel
        </span>
        <span :class="['audit-source-chip', { unavailable: !overview.sources.journal.available }]">
          <i></i> Journal
        </span>
        <span :class="['audit-source-chip', { unavailable: !overview.sources.services.available }]">
          <i></i> Serviços
        </span>
        <span :class="['audit-source-chip', { unavailable: !overview.sources.integrity.available || !overview.integrity.verified }]">
          <i></i> {{ overview.integrity.verified ? `Cadeia íntegra · ${overview.integrity.checked}` : 'Integridade pendente' }}
        </span>
      </div>
      <div class="audit-hero-actions">
        <button type="button" class="btn btn-primary" :disabled="loading" @click="refresh()">
          {{ loading ? 'Atualizando…' : 'Atualizar agora' }}
        </button>
        <button id="log-pause-btn" type="button" class="btn btn-ghost" @click="toggleLogPause">
          {{ paused ? 'Retomar atualização' : 'Pausar atualização' }}
        </button>
      </div>
    </section>

    <div v-if="error" class="audit-alert audit-alert-error" role="alert">
      <strong>Auditoria indisponível</strong>
      <span>{{ error }}</span>
      <button type="button" class="btn btn-ghost" @click="refresh()">Tentar novamente</button>
    </div>

    <div
      v-if="overview.sources.integrity.available && overview.integrity.checked > 0 && !overview.integrity.verified"
      class="audit-alert audit-alert-error"
      role="alert"
    >
      <strong>Integridade da trilha comprometida</strong>
      <span>O encadeamento SHA-256 divergiu no registro {{ overview.integrity.brokenAt || 'desconhecido' }}. Preserve o banco e investigue antes de confiar no histórico.</span>
    </div>

    <div
      v-for="warning in sourceWarnings"
      :key="warning.source"
      class="audit-alert audit-alert-warning"
      role="status"
    >
      <strong>Fonte {{ sourceNames[warning.source] || warning.source }} indisponível</strong>
      <span>{{ warning.message }}</span>
    </div>

    <section class="audit-stats" aria-label="Resumo da auditoria">
      <div class="audit-stat audit-stat-blue">
        <span>EVENTOS EXIBIDOS</span>
        <strong>{{ overview.summary.totalEvents }}</strong>
        <small>no conjunto carregado</small>
      </div>
      <div class="audit-stat audit-stat-red">
        <span>ERROS VISÍVEIS</span>
        <strong>{{ overview.summary.errors }}</strong>
        <small>prioridade crítica</small>
      </div>
      <div class="audit-stat audit-stat-amber">
        <span>AVISOS VISÍVEIS</span>
        <strong>{{ overview.summary.warnings }}</strong>
        <small>requerem contexto</small>
      </div>
      <div class="audit-stat audit-stat-violet">
        <span>AÇÕES VISÍVEIS VIA PAINEL</span>
        <strong>{{ overview.summary.panelActions }}</strong>
        <small>com ator e origem</small>
      </div>
      <div class="audit-stat audit-stat-teal">
        <span>SERVIÇOS ATIVOS</span>
        <strong>{{ overview.summary.servicesActive }}<em>/{{ overview.summary.servicesTotal }}</em></strong>
        <small>estado atual</small>
      </div>
    </section>

    <section class="audit-filter-panel" aria-label="Filtros de auditoria">
      <div class="audit-filter-copy">
        <span>Explorar eventos</span>
        <small>Os filtros consultam as fontes reais e preservam a ordem mais recente.</small>
      </div>
      <div class="audit-filter-grid logs-toolbar">
        <label class="audit-field audit-field-search">
          <span>BUSCA LIVRE</span>
          <input v-model="search" type="search" class="logs-search" placeholder="Mensagem, ação, ator, IP ou serviço…" />
        </label>
        <label class="audit-field">
          <span>FONTE</span>
          <UiSelect :model-value="sourceFilter" :options="sourceOptions" aria-label="Filtrar fonte" compact @update:model-value="setSource" />
        </label>
        <label class="audit-field">
          <span>SERVIÇO</span>
          <UiSelect id="logs-service-filter" :model-value="serviceFilter" :options="serviceOptions" class="logs-service-filter" aria-label="Filtrar serviço" compact @update:model-value="setService" />
        </label>
        <label class="audit-field">
          <span>NÍVEL</span>
          <UiSelect id="logs-level-filter" :model-value="levelFilter" :options="levelOptions" class="logs-level-filter" aria-label="Filtrar nível" compact @update:model-value="setLevel" />
        </label>
        <label class="audit-field">
          <span>PERÍODO</span>
          <UiSelect :model-value="periodFilter" :options="periodOptions" aria-label="Selecionar período" compact @update:model-value="setPeriod" />
        </label>
        <label class="audit-field">
          <span>LIMITE</span>
          <UiSelect :model-value="limitFilter" :options="limitOptions" aria-label="Limitar eventos" compact @update:model-value="setLimit" />
        </label>
        <div class="audit-filter-actions">
          <button type="button" class="btn btn-ghost" @click="clearLogs">Limpar filtros</button>
          <div class="audit-export-group">
            <button
              type="button"
              class="btn btn-ghost audit-export-btn"
              :disabled="!overview.events.length || exporting"
              title="Exportar todos os registros de auditoria correspondentes aos filtros ativos"
              @click="exportCSV('all')"
            >
              {{ exporting ? 'Exportando…' : 'Exportar CSV' }}
            </button>
            <button
              type="button"
              class="btn btn-ghost audit-export-sub-btn"
              :disabled="!overview.events.length || exporting"
              title="Exportar apenas os eventos exibidos na tela atual"
              aria-label="Exportar página atual em CSV"
              @click="exportCSV('visible')"
            >
              Pág.
            </button>
          </div>
        </div>
      </div>
    </section>

    <div class="audit-workspace">
      <section class="card audit-timeline-card">
        <header class="card-header audit-card-header">
          <div>
            <span class="card-title">Linha do tempo</span>
            <small v-if="overview.generatedAt">Atualizada {{ auditRelativeTime(overview.generatedAt) }}</small>
          </div>
          <span :class="['pill', paused ? 'pill-warn' : 'pill-ok']">{{ paused ? 'PAUSADA' : 'AO VIVO' }}</span>
        </header>

        <div class="logs-table-head" aria-hidden="true">
          <span>HORÁRIO</span><span>NÍVEL</span><span>SERVIÇO</span><span>EVENTO</span><span>ORIGEM</span><span></span>
        </div>
        <div id="log-container" class="logs-container" aria-live="polite" :aria-busy="loading">
          <div v-if="loading && !loaded" class="audit-empty-state">
            <span class="audit-loader"></span>
            <strong>Consultando fontes operacionais…</strong>
            <small>Lendo trilha persistida, journal e estado dos serviços.</small>
          </div>
          <div v-else-if="!overview.events.length" class="audit-empty-state">
            <span class="audit-empty-orbit"></span>
            <strong>Nenhum evento encontrado neste recorte</strong>
            <small>Ajuste o período ou os filtros; nenhum dado de demonstração é inserido.</small>
          </div>
          <article v-for="{ event, presentation } in timelineEvents" v-else :key="event.id" :class="['logs-line', `logs-level-${event.level.toUpperCase()}`]">
            <button
              type="button"
              class="audit-event-row"
              :disabled="!presentation.hasDetails"
              :aria-expanded="presentation.hasDetails ? isExpanded(event.id) : undefined"
              @click="presentation.hasDetails && toggleExpanded(event.id)"
            >
              <span class="logs-timestamp" :title="event.timestamp">
                <strong>{{ auditDateTime(event.timestamp) }}</strong><small>{{ auditRelativeTime(event.timestamp) }}</small>
              </span>
              <span :class="['logs-level', `audit-level-${event.level}`]">{{ levelLabels[event.level] }}</span>
              <span :class="['logs-service', `logs-service-${event.service}`]">{{ serviceLabels[event.service] || event.service }}</span>
              <span class="logs-message">
                <strong :title="presentation.title">{{ presentation.title }}</strong>
                <small v-if="presentation.meta.length" class="audit-event-meta">
                  <span v-for="item in presentation.meta" :key="item">{{ item }}</span>
                </small>
              </span>
              <span class="audit-event-source"><strong>{{ sourceLabels[event.source] }}</strong><small>{{ event.actor || event.unit || 'serviço' }}</small></span>
              <span v-if="presentation.hasDetails" :class="['audit-event-chevron', { open: isExpanded(event.id) }]">⌄</span>
            </button>
            <div v-if="isExpanded(event.id)" class="audit-event-details">
              <dl>
                <div v-if="event.actor"><dt>Ator</dt><dd>{{ event.actor }}</dd></div>
                <div v-if="event.clientIp"><dt>IP de origem</dt><dd>{{ event.clientIp }}</dd></div>
                <div v-if="event.outcome"><dt>Resultado</dt><dd>{{ outcomeLabels[event.outcome] || event.outcome }}</dd></div>
                <div v-if="event.targetType"><dt>Tipo do alvo</dt><dd>{{ event.targetType }}</dd></div>
                <div v-if="event.targetId"><dt>Identificador do alvo</dt><dd>{{ event.targetId }}</dd></div>
                <div v-if="event.requestId"><dt>Correlação</dt><dd>{{ event.requestId }}</dd></div>
                <div v-if="event.integrity"><dt>Hash do evento</dt><dd>{{ event.integrity }}</dd></div>
                <div v-if="event.unit"><dt>Unidade</dt><dd>{{ event.unit }}</dd></div>
                <div v-if="event.pid"><dt>PID</dt><dd>{{ event.pid }}</dd></div>
                <div v-for="detail in presentation.details" :key="`${detail.key}:${detail.value}`"><dt>{{ detail.key }}</dt><dd>{{ detail.value }}</dd></div>
                <div v-if="presentation.rawMessage" class="audit-detail-raw"><dt>Registro original</dt><dd><code>{{ presentation.rawMessage }}</code></dd></div>
              </dl>
            </div>
          </article>
        </div>
      </section>

      <aside class="card audit-services-card">
        <header class="card-header audit-card-header">
          <div><span class="card-title">Saúde dos serviços</span><small>Estado operacional atual</small></div>
          <span class="pill pill-info">{{ overview.services.length }}</span>
        </header>
        <div class="audit-service-list">
          <div v-if="!overview.services.length" class="audit-service-empty">Estado dos serviços indisponível.</div>
          <article v-for="service in overview.services" :key="service.id" :class="['audit-service', `is-${service.status}`]">
            <span class="audit-service-dot" aria-hidden="true"></span>
            <div class="audit-service-copy">
              <strong>{{ service.name }}</strong>
              <small>{{ service.unit }}</small>
            </div>
            <span class="audit-service-state">{{ serviceStateLabel(service) }}</span>
            <dl>
              <div><dt>PID</dt><dd>{{ service.pid || '—' }}</dd></div>
              <div><dt>MEM</dt><dd>{{ service.memory }}</dd></div>
              <div><dt>UPTIME</dt><dd>{{ service.uptime }}</dd></div>
            </dl>
          </article>
        </div>
      </aside>
    </div>
  </div>
</template>
