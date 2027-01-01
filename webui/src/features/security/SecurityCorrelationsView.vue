<script setup lang="ts">
import UiSelect from '@/shared/ui/UiSelect.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { useSecurityCorrelations } from './useSecurityCorrelations'
import { canOpenSecuritySource, openSecuritySource, securitySourceActionLabel } from './securityNavigation'

const security = useSecurityCorrelations()
const periodOptions = [{ value: 24, label: '24 horas' }, { value: 168, label: '7 dias' }, { value: 720, label: '30 dias' }] satisfies readonly UiSelectOption[]
const kindOptions = [{ value: 'all', label: 'Todos os tipos' }, { value: 'network_activity', label: 'Atividade de rede' }, { value: 'host_risk_context', label: 'Contexto do host' }] satisfies readonly UiSelectOption[]
const severityOptions = [{ value: 'all', label: 'Todas' }, { value: 'high', label: 'Alta' }, { value: 'medium', label: 'Média' }, { value: 'low', label: 'Baixa' }] satisfies readonly UiSelectOption[]
const confidenceOptions = [{ value: 'all', label: 'Todas' }, { value: 'high', label: 'Alta' }, { value: 'medium', label: 'Média' }, { value: 'low', label: 'Baixa' }] satisfies readonly UiSelectOption[]
const statusOptions = [{ value: 'all', label: 'Todos' }, { value: 'review_required', label: 'Revisar' }, { value: 'contained', label: 'Contida' }] satisfies readonly UiSelectOption[]

function setFilter(key: 'hours' | 'kind' | 'severity' | 'confidence' | 'status', value: UiSelectValue) {
  ;(security.filters as Record<string, UiSelectValue>)[key] = value
  void security.load()
}
</script>

<template>
  <section class="security-section security-correlations-view" data-security-module="correlations" data-feature-status="s7-correlations">
    <header class="security-section-heading">
      <div><span class="security-eyebrow">Relações entre evidências</span><h1>Correlações</h1><p>Relaciona sinais somente quando entidade e tempo são compatíveis. O agrupamento melhora o contexto de investigação, não prova causalidade e não executa resposta automática.</p></div>
      <div class="security-section-actions"><span class="pill pill-info">Somente leitura</span><button type="button" class="btn btn-ghost" :disabled="security.loading.value" @click="security.load">{{ security.loading.value ? 'Atualizando…' : 'Atualizar' }}</button></div>
    </header>

    <div v-if="security.error.value" class="security-alert err" role="alert"><strong>Correlações indisponíveis</strong><span>{{ security.error.value }}</span></div>
    <div v-for="(message, source) in security.page.value.source_errors || {}" :key="source" class="security-alert warn" role="status"><strong>{{ security.sourceLabel(source) }}</strong><span>{{ message }}</span></div>
    <div v-if="security.page.value.truncated" class="security-alert warn" role="status"><strong>Resultado limitado</strong><span>A janela contém mais candidatos do que o limite de segurança. Refine o período ou os filtros.</span></div>

    <div class="stats-strip security-stats-strip" aria-label="Resumo das correlações">
      <div class="stat-cell"><div class="stat-label">Correlações</div><div class="stat-val num">{{ security.correlations.value.length }}</div><span>na janela atual</span></div>
      <div class="stat-cell"><div class="stat-label">Alta prioridade</div><div :class="['stat-val', { err: security.highCount.value > 0 }]">{{ security.highCount.value }}</div><span>herdada das evidências</span></div>
      <div class="stat-cell"><div class="stat-label">Alta confiança</div><div class="stat-val">{{ security.highConfidenceCount.value }}</div><span>entidade + tempo compatíveis</span></div>
      <div class="stat-cell"><div class="stat-label">Contidas</div><div class="stat-val ok">{{ security.containedCount.value }}</div><span>bloqueio já observado</span></div>
    </div>

    <article class="card security-filter-card"><div class="card-body security-filter-grid">
      <label><span>Período</span><UiSelect :model-value="security.filters.hours" :options="periodOptions" compact @update:model-value="setFilter('hours', $event)" /></label>
      <label><span>Tipo</span><UiSelect :model-value="security.filters.kind" :options="kindOptions" compact @update:model-value="setFilter('kind', $event)" /></label>
      <label><span>Prioridade</span><UiSelect :model-value="security.filters.severity" :options="severityOptions" compact @update:model-value="setFilter('severity', $event)" /></label>
      <label><span>Confiança</span><UiSelect :model-value="security.filters.confidence" :options="confidenceOptions" compact @update:model-value="setFilter('confidence', $event)" /></label>
      <label><span>Estado</span><UiSelect :model-value="security.filters.status" :options="statusOptions" compact @update:model-value="setFilter('status', $event)" /></label>
      <label class="security-filter-search"><span>Pesquisar</span><div><input v-model="security.filters.search" maxlength="160" placeholder="IP, domínio, processo, evidência…" @keyup.enter="security.load"><button type="button" class="btn btn-ghost" :disabled="security.loading.value" @click="security.load">Buscar</button></div></label>
    </div></article>

    <div class="security-correlation-list">
      <article v-for="correlation in security.correlations.value" :key="correlation.id" :class="['card', 'security-correlation-card', `severity-${correlation.severity}`]">
        <div class="card-header security-correlation-head"><div><div class="security-finding-meta"><span class="pill pill-info">{{ security.kindLabel(correlation.kind) }}</span><span :class="['badge', `sev-${correlation.severity === 'info' ? 'low' : correlation.severity}`]">{{ security.severityLabel(correlation.severity) }}</span><span class="pill pill-gray">Confiança {{ security.confidenceLabel(correlation.confidence) }}</span><span :class="correlation.status === 'contained' ? 'pill pill-ok' : 'pill pill-warn'">{{ security.statusLabel(correlation.status) }}</span></div><strong>{{ correlation.title }}</strong><p>{{ correlation.summary }}</p></div><time>{{ security.formatTime(correlation.last_seen) }}</time></div>
        <div class="card-body security-correlation-body">
          <div v-if="correlation.entities.length" class="security-entity-row"><span v-for="entity in correlation.entities" :key="`${entity.type}:${entity.value}`"><b>{{ entity.type }}</b>{{ entity.value }}</span></div>
          <div class="security-evidence-list"><article v-for="evidence in correlation.evidence" :key="`${evidence.source}:${evidence.source_ref}`" class="security-evidence-item"><span class="pill pill-gray">{{ security.sourceLabel(evidence.source) }}</span><div><strong>{{ evidence.title }}</strong><small v-if="evidence.resource">{{ evidence.resource }}</small><code>{{ evidence.source_ref }}</code></div><div class="security-evidence-side"><time>{{ security.formatTime(evidence.observed_at) }}</time><button v-if="canOpenSecuritySource(evidence.source)" type="button" class="btn btn-ghost security-evidence-open" @click="openSecuritySource(evidence.source)">{{ securitySourceActionLabel(evidence.source) }}</button></div></article></div>
          <ul v-if="correlation.rationale.length" class="security-rationale"><li v-for="reason in correlation.rationale" :key="reason">{{ reason }}</li></ul>
          <p v-if="correlation.recommendation" class="security-next-step"><b>Próximo passo:</b> {{ correlation.recommendation }}</p>
        </div>
      </article>
      <article v-if="!security.loading.value && !security.correlations.value.length" class="card security-empty-state"><div class="card-body"><strong>Nenhuma correlação confirmada nesta janela</strong><p>Achados isolados continuam disponíveis em Achados. O SECENTRAL não força agrupamentos sem evidência independente suficiente.</p></div></article>
    </div>

    <article class="card security-scope-card"><div class="card-header"><span class="card-title">Fronteira da correlação</span><span class="pill pill-info">Sem enforcement</span></div><div class="card-body"><p>Correlação usa sinais independentes e preserva cada evidência. Um grupo pode aumentar a prioridade de investigação, mas não cria bloqueios, regras, quarentena ou alteração automática de configuração.</p><p class="security-scope-note">Qualquer automação ou enforcement permanece reservado para S8 e deverá exigir política explícita, auditoria e rollback.</p></div></article>
  </section>
</template>
