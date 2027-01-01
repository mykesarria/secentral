<script setup lang="ts">
import { computed } from 'vue'

import type { SecurityFinding } from './security-findings.types'
import type { SecuritySourceId } from './types'
import { openSecuritySource, securitySourceActionLabel } from './securityNavigation'
import { useSecurityOverview } from './useSecurityOverview'

const emit = defineEmits<{
  openFindings: []
  openCorrelations: []
  openTetragon: []
  openLynis: []
  openChkrootkit: []
}>()

const security = useSecurityOverview()
const localSources = computed(() => security.sources.value.filter((source) => ['tetragon', 'lynis', 'chkrootkit'].includes(source.id)))
const networkSources = computed(() => security.sources.value.filter((source) => ['suricata', 'firewall', 'dns'].includes(source.id)))

function toneClass(tone: string): string {
  if (tone === 'ok') return 'pill pill-ok'
  if (tone === 'warn') return 'pill pill-warn'
  if (tone === 'danger') return 'pill pill-err'
  return 'pill pill-gray'
}

function severityClass(severity: SecurityFinding['severity']): string {
  if (severity === 'high') return 'pill pill-err'
  if (severity === 'medium') return 'pill pill-warn'
  if (severity === 'low') return 'pill pill-info'
  return 'pill pill-gray'
}

function severityLabel(severity: SecurityFinding['severity']): string {
  return ({ high: 'ALTO', medium: 'MÉDIO', low: 'BAIXO', info: 'INFO' } as const)[severity]
}

function findingSourceLabel(source: SecurityFinding['source']): string {
  return source === 'lynis' ? 'Lynis' : source === 'chkrootkit' ? 'chkrootkit' : 'Suricata'
}

function findingTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'horário indisponível'
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(date)
}

function openSource(source: SecuritySourceId) {
  openSecuritySource(source)
}

</script>

<template>
  <section class="security-section security-overview" data-security-overview="live">
    <header class="security-section-heading">
      <div>
        <span class="security-eyebrow">Visão consolidada</span>
        <h1>Postura de segurança</h1>
        <p>Estado real das fontes integradas. Cada mecanismo mantém sua própria semântica; correlação só aparece quando existe evidência independente compatível.</p>
      </div>
      <div class="security-section-actions">
        <span class="pill pill-info">{{ security.modeLabel.value }}</span>
        <button type="button" class="btn btn-ghost" @click="emit('openFindings')">Achados</button>
        <button type="button" class="btn btn-primary" @click="emit('openCorrelations')">Correlações</button>
        <button type="button" class="btn btn-ghost" :disabled="security.loading.value" @click="security.refresh">
          {{ security.loading.value ? 'Atualizando…' : 'Atualizar' }}
        </button>
      </div>
    </header>

    <div class="stats-strip security-stats-strip" aria-label="Resumo da coleta de segurança">
      <div class="stat-cell"><div class="stat-label">Fontes consultadas</div><div class="stat-val num">{{ security.confirmedSourceCount.value }}/{{ security.sources.value.length }}</div><span>telemetria disponível</span></div>
      <div class="stat-cell"><div class="stat-label">Com atenção</div><div :class="['stat-val', { warn: security.attentionSourceCount.value > 0 }]">{{ security.attentionSourceCount.value }}</div><span>fontes em atenção/falha</span></div>
      <div class="stat-cell"><div class="stat-label">Escopo</div><div class="stat-val">{{ security.modeLabel.value }}</div><span>modo operacional</span></div>
      <div class="stat-cell"><div class="stat-label">Última leitura</div><div class="stat-val security-time-value">{{ security.lastRefreshLabel.value }}</div><span>atualização da visão</span></div>
    </div>

    <div v-if="Object.keys(security.errors.value).length" class="security-alert warn" role="status">
      <strong>Coleta parcial</strong>
      <span>Uma ou mais fontes não responderam. Os cartões abaixo identificam cada indisponibilidade sem ocultar as fontes que continuam válidas.</span>
    </div>

    <section class="security-source-section" aria-labelledby="security-local-sources">
      <header><div><span class="security-eyebrow">Endpoint</span><h2 id="security-local-sources">Integridade do appliance</h2></div><p>Runtime, hardening e sinais de rootkit observados no host SECENTRAL.</p></header>
      <div class="security-source-grid">
      <article v-for="source in localSources" :key="source.id" class="card security-source-card" :data-security-source="source.id">
        <div class="card-header security-source-header">
          <div><span class="security-source-layer">{{ source.layer }}</span><span class="card-title">{{ source.label }}</span></div>
          <span :class="toneClass(security.sourceLoading.value[source.id] ? 'muted' : source.tone)">{{ security.sourceLoading.value[source.id] ? 'Consultando…' : source.status }}</span>
        </div>
        <div class="card-body security-source-body">
          <p>{{ security.sourceLoading.value[source.id] ? 'Atualizando esta fonte sem bloquear as demais…' : source.detail }}</p>
          <div class="security-source-facts">
            <div><span>Sinal</span><strong>{{ security.sourceLoading.value[source.id] ? '—' : source.primaryMetric }}</strong></div>
            <div><span>Contexto</span><strong>{{ security.sourceLoading.value[source.id] ? '—' : source.secondaryMetric }}</strong></div>
          </div>
          <button type="button" class="btn btn-ghost security-source-action" @click="openSource(source.id)">{{ securitySourceActionLabel(source.id) }}</button>
        </div>
      </article>
      </div>
    </section>

    <section class="security-source-section" aria-labelledby="security-network-sources">
      <header><div><span class="security-eyebrow">Rede e borda</span><h2 id="security-network-sources">Proteção do tráfego</h2></div><p>Detecção, aplicação de política e resolução DNS para o host ou a rede encaminhada.</p></header>
      <div class="security-source-grid">
      <article v-for="source in networkSources" :key="source.id" class="card security-source-card" :data-security-source="source.id">
        <div class="card-header security-source-header">
          <div><span class="security-source-layer">{{ source.layer }}</span><span class="card-title">{{ source.label }}</span></div>
          <span :class="toneClass(security.sourceLoading.value[source.id] ? 'muted' : source.tone)">{{ security.sourceLoading.value[source.id] ? 'Consultando…' : source.status }}</span>
        </div>
        <div class="card-body security-source-body">
          <p>{{ security.sourceLoading.value[source.id] ? 'Atualizando esta fonte sem bloquear as demais…' : source.detail }}</p>
          <div class="security-source-facts">
            <div><span>Sinal</span><strong>{{ security.sourceLoading.value[source.id] ? '—' : source.primaryMetric }}</strong></div>
            <div><span>Contexto</span><strong>{{ security.sourceLoading.value[source.id] ? '—' : source.secondaryMetric }}</strong></div>
          </div>
          <button type="button" class="btn btn-ghost security-source-action" @click="openSource(source.id)">{{ securitySourceActionLabel(source.id) }}</button>
        </div>
      </article>
      </div>
    </section>

    <article class="card security-recent-card">
      <div class="card-header security-recent-header">
        <div>
          <span class="security-source-layer">Normalização · últimas 24h</span>
          <span class="card-title">Achados recentes</span>
        </div>
        <button type="button" class="btn btn-ghost" @click="emit('openFindings')">Ver todos</button>
      </div>
      <div class="card-body security-recent-body">
        <div v-if="security.recentFindingsLoading.value" class="security-empty-state">
          <strong>Consultando achados…</strong>
          <p>Esta coleta é independente dos cartões de saúde acima.</p>
        </div>
        <div v-else-if="security.recentFindingsError.value && !security.recentFindings.value.length" class="security-alert warn" role="status">
          <strong>Achados indisponíveis</strong><span>{{ security.recentFindingsError.value }}</span>
        </div>
        <div v-else-if="!security.recentFindings.value.length" class="security-empty-state">
          <strong>Nenhum achado normalizado nas últimas 24 horas.</strong>
          <p>Eventos de runtime sem evidência de risco não são promovidos automaticamente a achados.</p>
        </div>
        <div v-else class="security-recent-list">
          <button
            v-for="finding in security.recentFindings.value"
            :key="finding.id"
            type="button"
            class="security-recent-row"
            @click="emit('openFindings')"
          >
            <span :class="severityClass(finding.severity)">{{ severityLabel(finding.severity) }}</span>
            <strong>{{ findingSourceLabel(finding.source) }}</strong>
            <span class="security-recent-title">{{ finding.title }}</span>
            <time :datetime="finding.observed_at">{{ findingTime(finding.observed_at) }}</time>
          </button>
        </div>
        <div v-if="security.recentFindingsError.value && security.recentFindings.value.length" class="security-alert warn" role="status">
          <strong>Coleta parcial</strong><span>{{ security.recentFindingsError.value }}</span>
        </div>
      </div>
    </article>

    <article class="card security-scope-card">
      <div class="card-header"><span class="card-title">Limite de responsabilidade</span><span class="pill pill-gray">{{ security.modeLabel.value }}</span></div>
      <div class="card-body">
        <p>{{ security.scopeSummary.value }}</p>
        <p class="security-scope-note">No modo Gateway, Tetragon, Lynis e chkrootkit continuam observando o próprio appliance; tráfego apenas encaminhado permanece sob Suricata, nftables, DNS e conntrack.</p>
      </div>
    </article>
  </section>
</template>
