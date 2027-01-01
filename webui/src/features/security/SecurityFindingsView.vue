<script setup lang="ts">
import UiSelect from '@/shared/ui/UiSelect.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { useSecurityFindings } from './useSecurityFindings'
import { openSecuritySource, securitySourceActionLabel } from './securityNavigation'

const security = useSecurityFindings()
const periodOptions = [{ value: 24, label: '24 horas' }, { value: 168, label: '7 dias' }, { value: 720, label: '30 dias' }] satisfies readonly UiSelectOption[]
const sourceOptions = [{ value: 'all', label: 'Todas as fontes' }, { value: 'lynis', label: 'Lynis' }, { value: 'chkrootkit', label: 'chkrootkit' }, { value: 'suricata', label: 'Suricata' }] satisfies readonly UiSelectOption[]
const classOptions = [{ value: 'all', label: 'Todas as classes' }, { value: 'posture', label: 'Postura' }, { value: 'compromise_indicator', label: 'Indício local' }, { value: 'network_alert', label: 'Alerta de rede' }] satisfies readonly UiSelectOption[]
const severityOptions = [{ value: 'all', label: 'Todas' }, { value: 'high', label: 'Alta' }, { value: 'medium', label: 'Média' }, { value: 'low', label: 'Baixa' }, { value: 'info', label: 'Informativa' }] satisfies readonly UiSelectOption[]
const statusOptions = [{ value: 'all', label: 'Todos' }, { value: 'review_required', label: 'Revisar' }, { value: 'advisory', label: 'Recomendação' }, { value: 'incomplete', label: 'Incompleto' }, { value: 'detected', label: 'Detectado' }, { value: 'blocked', label: 'Bloqueado' }] satisfies readonly UiSelectOption[]

function setFilter(key: 'hours' | 'source' | 'class' | 'severity' | 'status', value: UiSelectValue) {
  ;(security.filters as Record<string, UiSelectValue>)[key] = value
  void security.load()
}
</script>

<template>
  <section class="security-section security-findings-view" data-security-module="findings" data-feature-status="s6-normalized-findings">
    <header class="security-section-heading">
      <div>
        <span class="security-eyebrow">Observações com proveniência</span>
        <h1>Achados</h1>
        <p>Lynis, chkrootkit e Suricata compartilham uma forma de leitura sem perder a origem. Esta visão mostra observações individuais; relacionamentos entre fontes ficam em Correlações.</p>
      </div>
      <div class="security-section-actions">
        <span class="pill pill-gray">Sem score global</span>
        <button type="button" class="btn btn-ghost" :disabled="security.loading.value" @click="security.load">{{ security.loading.value ? 'Atualizando…' : 'Atualizar' }}</button>
      </div>
    </header>

    <div v-if="security.error.value" class="security-alert err" role="alert"><strong>Achados indisponíveis</strong><span>{{ security.error.value }}</span></div>
    <div v-for="(message, source) in security.page.value.source_errors || {}" :key="source" class="security-alert warn" role="status"><strong>{{ security.sourceLabel(source) }}</strong><span>{{ message }}</span></div>
    <div v-if="security.page.value.truncated" class="security-alert warn" role="status"><strong>Resultado limitado</strong><span>Há mais observações no período. Refine os filtros ou reduza a janela.</span></div>

    <div class="stats-strip security-stats-strip" aria-label="Resumo dos achados">
      <div class="stat-cell"><div class="stat-label">Observações</div><div class="stat-val num">{{ security.findings.value.length }}</div><span>na janela atual</span></div>
      <div class="stat-cell"><div class="stat-label">Alta prioridade</div><div :class="['stat-val', { err: security.highCount.value > 0 }]">{{ security.highCount.value }}</div><span>requerem atenção</span></div>
      <div class="stat-cell"><div class="stat-label">Exigem revisão</div><div :class="['stat-val', { warn: security.reviewCount.value > 0 }]">{{ security.reviewCount.value }}</div><span>validação do operador</span></div>
      <div class="stat-cell"><div class="stat-label">Bloqueadas</div><div class="stat-val ok">{{ security.blockedCount.value }}</div><span>ação já observada</span></div>
    </div>

    <article class="card security-filter-card">
      <div class="card-body security-filter-grid">
        <label><span>Período</span><UiSelect :model-value="security.filters.hours" :options="periodOptions" compact @update:model-value="setFilter('hours', $event)" /></label>
        <label><span>Fonte</span><UiSelect :model-value="security.filters.source" :options="sourceOptions" compact @update:model-value="setFilter('source', $event)" /></label>
        <label><span>Classe</span><UiSelect :model-value="security.filters.class" :options="classOptions" compact @update:model-value="setFilter('class', $event)" /></label>
        <label><span>Prioridade</span><UiSelect :model-value="security.filters.severity" :options="severityOptions" compact @update:model-value="setFilter('severity', $event)" /></label>
        <label><span>Estado</span><UiSelect :model-value="security.filters.status" :options="statusOptions" compact @update:model-value="setFilter('status', $event)" /></label>
        <label class="security-filter-search"><span>Pesquisar</span><div><input v-model="security.filters.search" maxlength="160" placeholder="assinatura, teste, recurso…" @keyup.enter="security.load"><button type="button" class="btn btn-ghost" :disabled="security.loading.value" @click="security.load">Buscar</button></div></label>
      </div>
    </article>

    <article class="card security-findings-card">
      <div class="card-header"><span class="card-title">Observações normalizadas</span><span class="pill pill-gray">{{ security.sourceCount.value }} fonte(s)</span></div>
      <div class="card-body security-findings-list">
        <article v-for="finding in security.findings.value" :key="finding.id" :class="['security-normalized-finding', `severity-${finding.severity}`]">
          <div class="security-finding-meta"><span class="pill pill-gray">{{ security.sourceLabel(finding.source) }}</span><span :class="['badge', `sev-${finding.severity === 'info' ? 'low' : finding.severity}`]">{{ security.severityLabel(finding.severity) }}</span><span class="pill pill-info">{{ security.classLabel(finding.class) }}</span><span class="pill pill-gray">{{ security.statusLabel(finding.status) }}</span><time>{{ security.formatTime(finding.observed_at) }}</time></div>
          <strong>{{ finding.title }}</strong>
          <p v-if="finding.description">{{ finding.description }}</p>
          <dl><div v-if="finding.resource"><dt>Recurso</dt><dd>{{ finding.resource }}</dd></div><div v-if="finding.category"><dt>Categoria</dt><dd>{{ finding.category }}</dd></div><div><dt>Proveniência</dt><dd><code>{{ finding.source_ref }}</code></dd></div><div><dt>Escopo</dt><dd>{{ finding.scope === 'network' ? 'Rede observada' : 'Appliance local' }}</dd></div></dl>
          <p v-if="finding.recommendation" class="security-finding-recommendation"><b>Próximo passo:</b> {{ finding.recommendation }}</p>
          <div class="security-item-actions"><button type="button" class="btn btn-ghost" @click="openSecuritySource(finding.source)">{{ securitySourceActionLabel(finding.source) }}</button></div>
        </article>
        <div v-if="!security.loading.value && !security.findings.value.length" class="security-empty-state"><strong>Nenhum achado corresponde aos filtros</strong><p>Amplie a janela ou remova filtros para consultar outras observações.</p></div>
      </div>
    </article>

    <article class="card security-scope-card"><div class="card-header"><span class="card-title">Como interpretar</span><span class="pill pill-info">Proveniência preservada</span></div><div class="card-body"><p>A prioridade é operacional e específica da fonte. Um achado não é um score global nem uma confirmação automática de comprometimento.</p><p class="security-scope-note">Use Correlações para verificar se fontes independentes observaram a mesma entidade em uma janela temporal compatível.</p></div></article>
  </section>
</template>
