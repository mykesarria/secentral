<script setup lang="ts">
import { computed, ref } from 'vue'

import type { LynisScanSummary } from './lynis.types'
import { useLynis } from './useLynis'

const lynis = useLynis()
type LynisTab = 'summary' | 'findings' | 'hardening' | 'report' | 'history'
const activeTab = ref<LynisTab>('summary')
const reportSearch = ref('')

const runtime = computed(() => lynis.overview.value.runtime)
const selected = computed(() => lynis.selectedSummary.value)
const hardeningFindings = computed(() => lynis.findings.value.filter((item) => item.kind === 'suggestion' || Boolean(item.solution)))
const filteredReport = computed(() => {
  const query = reportSearch.value.trim().toLocaleLowerCase('pt-BR')
  if (!query) return lynis.report.value
  return lynis.report.value.filter((entry) => `${entry.key} ${entry.value}`.toLocaleLowerCase('pt-BR').includes(query))
})
const availabilityTone = computed(() => runtime.value.ready ? 'pill pill-ok' : runtime.value.scan_running ? 'pill pill-info' : 'pill pill-warn')
const stateTone = computed(() => lynis.statusTone(lynis.overview.value.scan_state))

async function openHistoryRun(run: LynisScanSummary) {
  if (await lynis.selectRun(run)) activeTab.value = 'summary'
}
</script>

<template>
  <section class="lynis-view" data-security-module="lynis" data-feature-status="lynis-complete">
    <header class="security-section-heading lynis-heading">
      <div>
        <span class="security-eyebrow">Postura local · hardening</span>
        <h1>Lynis</h1>
        <p>Auditoria sob demanda do appliance SECENTRAL com execução isolada. Achados e campos do relatório são normalizados; relatório bruto, log e caminhos privilegiados permanecem no Net-Daemon.</p>
      </div>
      <div class="security-section-actions">
        <span :class="availabilityTone">{{ lynis.installedLabel.value }}</span>
        <span :class="stateTone">{{ lynis.stateLabel.value }}</span>
        <button type="button" class="btn btn-ghost" :disabled="lynis.overviewLoading.value || lynis.historyLoading.value" @click="lynis.load">
          {{ lynis.overviewLoading.value || lynis.historyLoading.value ? 'Atualizando…' : 'Atualizar' }}
        </button>
        <button type="button" class="btn btn-primary" :disabled="!lynis.auditAllowed.value" @click="lynis.runAudit">
          {{ lynis.auditBusy.value ? 'Auditoria em andamento…' : 'Executar auditoria' }}
        </button>
      </div>
    </header>

    <div v-if="lynis.runtimeError.value" class="security-alert err" role="alert">
      <strong>Estado do auditor indisponível</strong><span>{{ lynis.runtimeError.value }}</span>
    </div>
    <div v-if="runtime.issue_message && runtime.issue_code !== 'scan_running'" class="security-alert warn" role="status">
      <strong>Lynis requer atenção</strong><span>{{ runtime.issue_message }}</span>
    </div>
    <div v-if="lynis.session.loading.value" class="security-alert info" role="status">
      <strong>Verificando permissões</strong><span>Confirmando se a sessão atual pode iniciar uma nova auditoria.</span>
    </div>
    <div v-else-if="lynis.session.loaded.value && !lynis.session.canScan.value" class="security-alert info" role="status">
      <strong>Somente leitura</strong><span>Seu perfil pode consultar resultados, mas executar uma auditoria exige Operador ou Administrador.</span>
    </div>
    <div v-if="selected?.status === 'failed' && selected.error_message" class="security-alert err" role="alert">
      <strong>Auditoria #{{ selected.id }} falhou</strong><span>{{ selected.error_message }}<template v-if="selected.error_code"> · código {{ selected.error_code }}</template></span>
    </div>
    <div v-if="lynis.historyError.value" class="security-alert warn" role="status">
      <strong>Histórico parcial</strong><span>{{ lynis.historyError.value }}</span>
    </div>
    <div v-if="lynis.toastVisible.value" :class="['security-alert', lynis.toastTone.value]" role="status">
      <strong>{{ lynis.toastTone.value === 'ok' ? 'Lynis' : 'Atenção' }}</strong><span>{{ lynis.toastMessage.value }}</span>
    </div>

    <nav class="tabs security-primary-tabs lynis-tabs" role="tablist" aria-label="Seções do Lynis">
      <button type="button" :class="['tab', { active: activeTab.value === 'summary' }]" role="tab" :aria-selected="activeTab.value === 'summary'" @click="activeTab = 'summary'">Resumo</button>
      <button type="button" :class="['tab', { active: activeTab.value === 'findings' }]" role="tab" :aria-selected="activeTab.value === 'findings'" @click="activeTab = 'findings'">Achados</button>
      <button type="button" :class="['tab', { active: activeTab.value === 'hardening' }]" role="tab" :aria-selected="activeTab.value === 'hardening'" @click="activeTab = 'hardening'">Hardening</button>
      <button type="button" :class="['tab', { active: activeTab.value === 'report' }]" role="tab" :aria-selected="activeTab.value === 'report'" @click="activeTab = 'report'">Relatório</button>
      <button type="button" :class="['tab', { active: activeTab.value === 'history' }]" role="tab" :aria-selected="activeTab.value === 'history'" @click="activeTab = 'history'">Histórico</button>
    </nav>

    <template v-if="activeTab === 'summary'">
      <div class="stats-strip security-stats-strip lynis-stats" aria-label="Resumo do Lynis">
        <div class="stat-cell"><div class="stat-label">Disponibilidade</div><div :class="['stat-val', { warn: !runtime.ready && !runtime.scan_running }]">{{ runtime.installed ? (runtime.ready ? 'Pronto' : runtime.scan_running ? 'Ocupado' : 'Revisar') : 'Ausente' }}</div><span>{{ runtime.version ? `versão ${runtime.version}` : 'versão não detectada' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Estado da auditoria</div><div :class="['stat-val', { warn: lynis.overview.value.scan_state === 'failed' }]">{{ lynis.stateLabel.value }}</div><span>{{ lynis.overview.value.active ? `execução #${lynis.overview.value.active.id}` : 'sem job privilegiado ativo' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Hardening</div><div class="stat-val num">{{ lynis.overview.value.latest?.hardening_index ?? '—' }}</div><span>última execução concluída</span></div>
        <div class="stat-cell"><div class="stat-label">Última execução</div><div class="stat-val security-time-value">{{ lynis.overview.value.latest ? lynis.formatTime(lynis.overview.value.latest.completed_at) : 'Nunca' }}</div><span>histórico persistente</span></div>
      </div>

      <article v-if="lynis.overview.value.active" class="card security-running-card">
        <div class="card-header"><div><span class="card-title">Auditoria em andamento</span><small>Execução #{{ lynis.overview.value.active.id }}</small></div><span class="pill pill-info">EXECUTANDO</span></div>
        <div class="card-body security-running-body">
          <div class="security-progress-ring" aria-hidden="true"></div>
          <div><strong>O Net-Daemon está auditando o sistema.</strong><p>O job continua no servidor mesmo se esta página for fechada. O resultado só entra no histórico após validação e normalização.</p></div>
          <time>início {{ lynis.formatTime(lynis.overview.value.active.started_at) }}</time>
        </div>
      </article>

      <div class="lynis-summary-grid">
        <article class="card lynis-result-card">
          <div class="card-header"><div><span class="card-title">Resultado selecionado</span><small v-if="selected">Execução #{{ selected.id }}</small></div><span v-if="selected" :class="lynis.statusTone(selected.status)">{{ lynis.statusLabel(selected.status) }}</span><span v-else class="pill pill-gray">SEM HISTÓRICO</span></div>
          <div v-if="selected" class="card-body">
            <div class="lynis-summary">
              <div class="lynis-score"><strong>{{ selected.hardening_index >= 0 ? selected.hardening_index : '—' }}</strong><span>índice de hardening</span></div>
              <div class="lynis-count warning"><strong>{{ selected.warning_count }}</strong><span>warnings</span></div>
              <div class="lynis-count"><strong>{{ selected.suggestion_count }}</strong><span>sugestões</span></div>
            </div>
            <dl class="security-run-facts">
              <div><dt>Início</dt><dd>{{ lynis.formatTime(selected.started_at) }}</dd></div>
              <div><dt>Fim</dt><dd>{{ selected.completed_at ? lynis.formatTime(selected.completed_at) : 'Em andamento' }}</dd></div>
              <div><dt>Duração</dt><dd>{{ lynis.formatDuration(selected.duration_ms) }}</dd></div>
              <div><dt>Testes</dt><dd>{{ selected.tests_performed || '—' }}</dd></div>
              <div><dt>Relatório processado</dt><dd>{{ lynis.formatBytes(selected.report_bytes) }}</dd></div>
              <div><dt>Escopo</dt><dd>{{ selected.operating_mode === 'gateway' ? 'appliance do gateway' : 'host local' }}</dd></div>
            </dl>
            <p v-if="selected.notice" class="security-normalization-note">{{ selected.notice }}</p>
          </div>
          <div v-else class="card-body security-empty-state"><strong>Nenhuma auditoria registrada</strong><p>Execute o Lynis para criar o primeiro resultado persistente.</p></div>
        </article>

        <article class="card lynis-runtime-card">
          <div class="card-header"><span class="card-title">Runtime e isolamento</span><span :class="availabilityTone">{{ runtime.ready ? 'SEGURO' : 'REVISAR' }}</span></div>
          <div class="card-body security-runtime-facts">
            <div><span>Pacote</span><strong>{{ runtime.installed ? (runtime.version || 'instalado') : 'não instalado' }}</strong></div>
            <div><span>lynis.timer</span><strong>{{ runtime.timer_status }} · {{ runtime.timer_masked ? 'mascarado' : 'não mascarado' }}</strong></div>
            <div><span>lynis.service</span><strong>{{ runtime.service_status }} · {{ runtime.service_active ? 'ativo' : 'inativo' }}</strong></div>
            <div><span>Agendamento</span><strong>{{ runtime.schedule_safe ? 'somente SECENTRAL' : 'conflito externo' }}</strong></div>
            <div><span>Persistência</span><strong>ciclo assíncrono recuperável</strong></div>
            <div><span>Escopo</span><strong>{{ runtime.operating_mode === 'gateway' ? 'appliance do gateway' : 'este host' }}</strong></div>
          </div>
        </article>
      </div>

      <article class="card security-scope-card">
        <div class="card-header"><span class="card-title">Limite de responsabilidade</span><span class="pill pill-gray">HOST LOCAL</span></div>
        <div class="card-body"><p>O Lynis audita apenas o Linux onde o SECENTRAL está instalado. Em modo Gateway, os clientes da LAN continuam fora deste escopo.</p><p class="security-scope-note">A execução usa timeout, binário fixo, perfil gerenciado, runtime isolado e temporários root-only. A guia Relatório expõe campos limitados e normalizados, sem transferir o relatório bruto, o stdout ou caminhos privilegiados.</p></div>
      </article>
    </template>

    <article v-else-if="activeTab === 'report'" class="card lynis-report-card">
      <div class="card-header">
        <div><span class="card-title">Relatório técnico normalizado</span><small v-if="selected">Execução #{{ selected.id }} · {{ lynis.report.value.length }} campo(s)</small></div>
        <span class="pill pill-gray">SOMENTE LEITURA</span>
      </div>
      <div class="card-body lynis-report-body">
        <div class="lynis-report-toolbar">
          <label><span>Buscar no relatório</span><input v-model="reportSearch" type="search" placeholder="Chave ou valor…" aria-label="Buscar no relatório Lynis"></label>
          <span>{{ filteredReport.length }} resultado(s)</span>
        </div>
        <div v-if="filteredReport.length" class="lynis-report-table-wrap">
          <table class="data-table lynis-report-table">
            <thead><tr><th>Campo</th><th>Valor normalizado</th></tr></thead>
            <tbody><tr v-for="(entry, index) in filteredReport" :key="`${entry.key}-${index}`"><td><code>{{ entry.key }}</code></td><td>{{ entry.value || '—' }}</td></tr></tbody>
          </table>
        </div>
        <div v-else-if="selected?.status === 'running'" class="security-empty-state"><strong>Auditoria em andamento</strong><p>Os campos serão publicados após o relatório ser validado e normalizado.</p></div>
        <div v-else-if="selected?.status === 'failed'" class="security-empty-state"><strong>Relatório indisponível</strong><p>A execução falhou antes de produzir um resultado confiável.</p></div>
        <div v-else class="security-empty-state"><strong>Nenhum campo disponível</strong><p>Selecione uma auditoria concluída ou ajuste a busca.</p></div>
        <p class="security-normalization-note">Os valores têm limites de tamanho e conteúdo. O arquivo original, o stdout e os caminhos privilegiados nunca atravessam a API.</p>
      </div>
    </article>

    <article v-else-if="activeTab === 'history'" class="card security-history-card">
      <div class="card-header"><div><span class="card-title">Histórico de auditorias</span><small>Até 100 execuções locais</small></div><span class="pill pill-gray">{{ lynis.history.value.length }}</span></div>
      <div class="card-body security-history-table-wrap">
        <table class="data-table security-history-table">
          <thead><tr><th>Execução</th><th>Estado</th><th>Hardening</th><th>Warnings</th><th>Sugestões</th><th>Duração</th><th></th></tr></thead>
          <tbody>
            <tr v-for="run in lynis.history.value" :key="run.id" :class="{ selected: selected?.id === run.id }">
              <td><strong>#{{ run.id }}</strong><small>{{ lynis.formatTime(run.completed_at || run.started_at) }}</small></td>
              <td><span :class="lynis.statusTone(run.status)">{{ lynis.statusLabel(run.status) }}</span></td>
              <td>{{ run.hardening_index >= 0 ? run.hardening_index : '—' }}</td><td>{{ run.warning_count }}</td><td>{{ run.suggestion_count }}</td><td>{{ lynis.formatDuration(run.duration_ms) }}</td>
              <td><button type="button" class="btn btn-ghost" @click="openHistoryRun(run)">Abrir</button></td>
            </tr>
          </tbody>
        </table>
        <div v-if="!lynis.history.value.length" class="security-empty-state"><strong>Nenhuma auditoria registrada</strong><p>O histórico aparecerá aqui após a primeira execução.</p></div>
      </div>
    </article>

    <article v-else class="card lynis-findings-card">
      <div class="card-header"><span class="card-title">{{ activeTab === 'findings' ? 'Achados da auditoria selecionada' : 'Oportunidades de hardening' }}</span><span class="pill pill-gray">{{ activeTab === 'findings' ? lynis.findings.value.length : hardeningFindings.length }}</span></div>
      <div class="card-body lynis-findings">
        <article v-for="(finding, index) in (activeTab === 'findings' ? lynis.findings.value : hardeningFindings)" :key="`${finding.kind}-${finding.test_id || index}`" :class="['lynis-finding', finding.kind]">
          <div><span :class="finding.kind === 'warning' ? 'pill pill-warn' : 'pill pill-info'">{{ finding.kind === 'warning' ? 'WARNING' : 'MELHORIA' }}</span><code v-if="finding.test_id">{{ finding.test_id }}</code></div>
          <strong>{{ finding.message }}</strong><p v-if="finding.context">{{ finding.context }}</p><p v-if="finding.solution" class="lynis-solution"><b>Ação sugerida:</b> {{ finding.solution }}</p>
        </article>
        <div v-if="selected?.status === 'running'" class="security-empty-state"><strong>Auditoria em andamento</strong><p>Os achados serão publicados após a normalização.</p></div>
        <div v-else-if="selected?.status === 'failed'" class="security-empty-state"><strong>Sem achados desta execução</strong><p>A auditoria falhou antes de produzir um resultado confiável.</p></div>
        <div v-else-if="!(activeTab === 'findings' ? lynis.findings.value.length : hardeningFindings.length)" class="security-empty-state"><strong>Nenhum achado disponível</strong><p>Selecione ou execute uma auditoria.</p></div>
      </div>
    </article>
  </section>
</template>
