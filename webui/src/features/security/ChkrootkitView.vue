<script setup lang="ts">
import { computed, ref } from 'vue'

import { useChkrootkit } from './useChkrootkit'
import type { ChkrootkitScanSummary } from './chkrootkit.types'

const chkrootkit = useChkrootkit()
type ChkrootkitTab = 'summary' | 'detections' | 'history'
const activeTab = ref<ChkrootkitTab>('summary')

const selected = computed(() => chkrootkit.selectedSummary.value)
const runtime = computed(() => chkrootkit.overview.value.runtime)
const signals = computed(() => chkrootkit.signals.value)
const incomplete = computed(() => chkrootkit.incomplete.value)
const availabilityTone = computed(() => runtime.value.ready ? 'pill pill-ok' : runtime.value.scan_running ? 'pill pill-info' : 'pill pill-warn')
const scanStateTone = computed(() => chkrootkit.statusTone(chkrootkit.overview.value.scan_state))
const selectedOther = computed(() => chkrootkit.otherCount.value)

async function openHistoryRun(run: ChkrootkitScanSummary) {
  if (await chkrootkit.selectRun(run)) {
    activeTab.value = 'summary'
  }
}
</script>

<template>
  <section class="chkrootkit-view" data-security-module="chkrootkit" data-feature-status="chkrootkit-complete">
    <header class="security-section-heading chkrootkit-heading">
      <div>
        <span class="security-eyebrow">Rootkits · indícios locais</span>
        <h1>chkrootkit</h1>
        <p>Varredura sob demanda do appliance SECENTRAL. Resultados como <strong>INFECTED</strong>, <strong>WARNING</strong> ou <strong>PACKET SNIFFER</strong> são indicadores para investigação; isoladamente não confirmam comprometimento.</p>
      </div>
      <div class="security-section-actions">
        <span :class="availabilityTone">{{ chkrootkit.installedLabel.value }}</span>
        <span :class="scanStateTone">{{ chkrootkit.stateLabel.value }}</span>
        <button type="button" class="btn btn-ghost" :disabled="chkrootkit.overviewLoading.value || chkrootkit.historyLoading.value" @click="chkrootkit.load">
          {{ chkrootkit.overviewLoading.value || chkrootkit.historyLoading.value ? 'Atualizando…' : 'Atualizar' }}
        </button>
        <button type="button" class="btn btn-primary" :disabled="!chkrootkit.scanAllowed.value" @click="chkrootkit.runScan">
          {{ chkrootkit.scanBusy.value ? 'Varredura em andamento…' : 'Executar varredura' }}
        </button>
      </div>
    </header>

    <div v-if="chkrootkit.runtimeError.value" class="security-alert err" role="alert">
      <strong>Estado do scanner indisponível</strong><span>{{ chkrootkit.runtimeError.value }}</span>
    </div>
    <div v-if="runtime.issue_message && runtime.issue_code !== 'scan_running'" class="security-alert warn" role="status">
      <strong>chkrootkit requer atenção</strong><span>{{ runtime.issue_message }}</span>
    </div>
    <div v-if="chkrootkit.session.loading.value" class="security-alert info" role="status">
      <strong>Verificando permissões</strong><span>Confirmando se a sessão atual pode executar uma nova varredura.</span>
    </div>
    <div v-else-if="chkrootkit.session.loaded.value && !chkrootkit.session.canScan.value" class="security-alert info" role="status">
      <strong>Somente leitura</strong><span>Seu perfil pode consultar resultados, mas executar uma nova varredura exige Operador ou Administrador.</span>
    </div>
    <div v-if="selected?.status === 'failed' && selected.error_message" class="security-alert err" role="alert">
      <strong>Varredura #{{ selected.id }} falhou</strong><span>{{ selected.error_message }}<template v-if="selected.error_code"> · código {{ selected.error_code }}</template></span>
    </div>
    <div v-if="chkrootkit.toastVisible.value" :class="['security-alert', chkrootkit.toastTone.value]" role="status">
      <strong>{{ chkrootkit.toastTone.value === 'ok' ? 'chkrootkit' : 'Atenção' }}</strong><span>{{ chkrootkit.toastMessage.value }}</span>
    </div>

    <nav class="tabs security-primary-tabs chkrootkit-tabs" role="tablist" aria-label="Seções do chkrootkit">
      <button type="button" :class="['tab', { active: activeTab.value === 'summary' }]" role="tab" :aria-selected="activeTab.value === 'summary'" @click="activeTab = 'summary'">Resumo</button>
      <button type="button" :class="['tab', { active: activeTab.value === 'detections' }]" role="tab" :aria-selected="activeTab.value === 'detections'" @click="activeTab = 'detections'">Detecções</button>
      <button type="button" :class="['tab', { active: activeTab.value === 'history' }]" role="tab" :aria-selected="activeTab.value === 'history'" @click="activeTab = 'history'">Histórico</button>
    </nav>

    <template v-if="activeTab === 'summary'">
      <div class="stats-strip security-stats-strip chkrootkit-stats" aria-label="Resumo do chkrootkit">
        <div class="stat-cell">
          <div class="stat-label">Disponibilidade</div>
          <div :class="['stat-val', { warn: !runtime.ready && !runtime.scan_running }]">{{ runtime.installed ? (runtime.ready ? 'Pronto' : runtime.scan_running ? 'Ocupado' : 'Revisar') : 'Ausente' }}</div>
          <span>{{ runtime.version ? `versão ${runtime.version}` : 'versão não detectada' }}</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Estado da varredura</div>
          <div :class="['stat-val', { warn: chkrootkit.overview.value.scan_state === 'failed' }]">{{ chkrootkit.stateLabel.value }}</div>
          <span>{{ chkrootkit.overview.value.active ? `execução #${chkrootkit.overview.value.active.id}` : 'sem job privilegiado ativo' }}</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Sinais</div>
          <div :class="['stat-val', 'num', { warn: (chkrootkit.overview.value.latest?.signal_count || 0) > 0 }]">{{ chkrootkit.overview.value.latest?.signal_count ?? '—' }}</div>
          <span>última execução concluída</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Última execução</div>
          <div class="stat-val security-time-value">{{ chkrootkit.overview.value.latest ? chkrootkit.formatTime(chkrootkit.overview.value.latest.completed_at) : 'Nunca' }}</div>
          <span>histórico persistente</span>
        </div>
      </div>

      <article v-if="chkrootkit.overview.value.active" class="card chkrootkit-running-card">
        <div class="card-header">
          <div><span class="card-title">Varredura em andamento</span><small>Execução #{{ chkrootkit.overview.value.active.id }}</small></div>
          <span class="pill pill-info">EXECUTANDO</span>
        </div>
        <div class="card-body chkrootkit-running-body">
          <div class="chkrootkit-spinner" aria-hidden="true"></div>
          <div><strong>O Net-Daemon está executando o chkrootkit.</strong><p>O job continua no servidor mesmo que esta página seja fechada. O SECENTRAL consulta o estado periodicamente e grava o resultado somente após normalização.</p></div>
          <time>início {{ chkrootkit.formatTime(chkrootkit.overview.value.active.started_at) }}</time>
        </div>
      </article>

      <div class="chkrootkit-summary-grid">
        <article class="card chkrootkit-result-card">
          <div class="card-header">
            <div><span class="card-title">Resultado selecionado</span><small v-if="selected">Execução #{{ selected.id }}</small></div>
            <span v-if="selected" :class="chkrootkit.statusTone(selected.status)">{{ chkrootkit.statusLabel(selected.status) }}</span>
            <span v-else class="pill pill-gray">SEM HISTÓRICO</span>
          </div>
          <div v-if="selected" class="card-body">
            <div class="chkrootkit-count-grid">
              <div><strong>{{ selected.tests_checked }}</strong><span>testes reconhecidos</span></div>
              <div class="clean"><strong>{{ selected.clean_count }}</strong><span>sem indícios</span></div>
              <div :class="{ attention: selected.signal_count > 0 }"><strong>{{ selected.signal_count }}</strong><span>sinais para revisão</span></div>
              <div><strong>{{ selected.incomplete_count }}</strong><span>não testados/ausentes</span></div>
              <div v-if="selectedOther > 0"><strong>{{ selectedOther }}</strong><span>resultados informativos</span></div>
            </div>
            <dl class="chkrootkit-run-facts">
              <div><dt>Início</dt><dd>{{ chkrootkit.formatTime(selected.started_at) }}</dd></div>
              <div><dt>Fim</dt><dd>{{ selected.completed_at ? chkrootkit.formatTime(selected.completed_at) : 'Em andamento' }}</dd></div>
              <div><dt>Duração</dt><dd>{{ chkrootkit.formatDuration(selected.duration_ms) }}</dd></div>
              <div><dt>Saída processada</dt><dd>{{ chkrootkit.formatBytes(selected.output_bytes) }}</dd></div>
              <div><dt>Modo SECENTRAL</dt><dd>{{ selected.operating_mode === 'gateway' ? 'Gateway · appliance local' : 'Host local' }}</dd></div>
              <div><dt>Versão</dt><dd>{{ selected.version || runtime.version || '—' }}</dd></div>
            </dl>
            <p v-if="selected.notice" class="chkrootkit-normalization-note">{{ selected.notice }}</p>
          </div>
          <div v-else class="card-body security-empty-state">
            <strong>Nenhuma varredura registrada</strong><p>Execute o chkrootkit para criar o primeiro resultado persistente.</p>
          </div>
        </article>

        <article class="card chkrootkit-runtime-card">
          <div class="card-header"><span class="card-title">Runtime e isolamento</span><span :class="availabilityTone">{{ runtime.ready ? 'SEGURO' : 'REVISAR' }}</span></div>
          <div class="card-body chkrootkit-runtime-facts">
            <div><span>Pacote</span><strong>{{ runtime.installed ? (runtime.version || 'instalado') : 'não instalado' }}</strong></div>
            <div><span>chkrootkit.timer</span><strong>{{ runtime.timer_status }} · {{ runtime.timer_masked ? 'mascarado' : 'não mascarado' }}</strong></div>
            <div><span>chkrootkit.service</span><strong>{{ runtime.service_status }} · {{ runtime.service_active ? 'ativo' : 'inativo' }}</strong></div>
            <div><span>RUN_DAILY</span><strong>{{ runtime.daily_status }} · {{ runtime.daily_enabled ? 'ativo' : 'desativado' }}</strong></div>
            <div><span>Agendamento</span><strong>{{ runtime.schedule_safe ? 'somente SECENTRAL' : 'conflito externo' }}</strong></div>
            <div><span>Escopo</span><strong>{{ runtime.operating_mode === 'gateway' ? 'appliance do gateway' : 'este host' }}</strong></div>
          </div>
        </article>
      </div>

      <article class="card security-scope-card chkrootkit-scope-card">
        <div class="card-header"><span class="card-title">Limite de responsabilidade</span><span class="pill pill-gray">{{ runtime.operating_mode === 'gateway' ? 'GATEWAY' : 'HOST LOCAL' }}</span></div>
        <div class="card-body">
          <p>O chkrootkit verifica somente o Linux onde o SECENTRAL está instalado. Em modo Gateway, isso continua significando o próprio appliance; os clientes da LAN não são varridos pelo chkrootkit.</p>
          <p class="security-scope-note">A execução usa o Net-Daemon privilegiado, binário e PATH fixos, limite de tempo e saída, diretório temporário root-only e <code>-n</code> para não atravessar NFS. O navegador nunca recebe a saída bruta do comando.</p>
        </div>
      </article>
    </template>

    <template v-else-if="activeTab === 'detections'">
      <div class="chkrootkit-detection-summary">
        <article class="card">
          <div class="card-header"><span class="card-title">Detecções normalizadas</span><span :class="signals.length ? 'pill pill-warn' : 'pill pill-ok'">{{ signals.length }} sinal(is)</span></div>
          <div class="card-body chkrootkit-findings">
            <article v-for="(finding, index) in signals" :key="`${finding.kind}-${finding.test || 'signal'}-${index}`" :class="['chkrootkit-finding', finding.kind]">
              <header><span :class="chkrootkit.findingTone(finding.kind)">{{ chkrootkit.findingLabel(finding.kind) }}</span><code v-if="finding.test">{{ finding.test }}</code></header>
              <strong>{{ finding.message }}</strong>
              <p>Trate como indicador para revisão contextual. A presença deste texto no chkrootkit não é, sozinha, confirmação de comprometimento.</p>
            </article>
            <div v-if="selected?.status === 'running'" class="security-empty-state"><strong>Varredura em andamento</strong><p>As detecções serão publicadas após o parser concluir a normalização.</p></div>
            <div v-else-if="selected?.status === 'failed'" class="security-empty-state"><strong>Sem detecções desta execução</strong><p>A execução falhou antes de produzir um resultado normalizado confiável.</p></div>
            <div v-else-if="!signals.length" class="security-empty-state"><strong>Nenhum sinal normalizado</strong><p>{{ selected ? 'A execução selecionada não produziu indicadores classificados para revisão.' : 'Selecione ou execute uma varredura.' }}</p></div>
          </div>
        </article>

        <article class="card">
          <div class="card-header"><span class="card-title">Verificações incompletas</span><span class="pill pill-gray">{{ incomplete.length }}</span></div>
          <div class="card-body chkrootkit-findings compact">
            <article v-for="(finding, index) in incomplete" :key="`${finding.kind}-${finding.test || 'incomplete'}-${index}`" :class="['chkrootkit-finding', 'incomplete']">
              <header><span :class="chkrootkit.findingTone(finding.kind)">{{ chkrootkit.findingLabel(finding.kind) }}</span><code v-if="finding.test">{{ finding.test }}</code></header>
              <strong>{{ finding.message }}</strong>
            </article>
            <div v-if="!incomplete.length" class="security-empty-state"><strong>Nenhuma incompletude registrada</strong><p>Ausências de binários e testes não executados aparecem aqui sem serem tratados como ameaça.</p></div>
          </div>
        </article>
      </div>
    </template>

    <template v-else>
      <article class="card chkrootkit-history-card">
        <div class="card-header">
          <div><span class="card-title">Histórico de varreduras</span><small>até 100 execuções persistidas</small></div>
          <span class="pill pill-gray">{{ chkrootkit.history.value.length }}</span>
        </div>
        <div v-if="chkrootkit.historyError.value" class="security-alert err"><strong>Histórico indisponível</strong><span>{{ chkrootkit.historyError.value }}</span></div>
        <div class="chkrootkit-history-table-wrap">
          <table class="tbl chkrootkit-history-table">
            <thead><tr><th>Execução</th><th>Estado</th><th>Data</th><th>Duração</th><th>Testes</th><th>Sinais</th><th>Incompletos</th><th></th></tr></thead>
            <tbody>
              <tr v-for="run in chkrootkit.history.value" :key="run.id" :class="{ selected: chkrootkit.selectedRun.value?.summary.id === run.id }">
                <td><strong>#{{ run.id }}</strong><small>{{ run.version || 'versão —' }} · {{ run.operating_mode }}</small></td>
                <td><span :class="chkrootkit.statusTone(run.status)">{{ chkrootkit.statusLabel(run.status) }}</span><small v-if="run.error_code">{{ run.error_code }}</small></td>
                <td>{{ chkrootkit.formatTime(run.completed_at || run.started_at) }}</td>
                <td class="num">{{ chkrootkit.formatDuration(run.duration_ms) }}</td>
                <td class="num">{{ run.tests_checked }}</td>
                <td class="num"><strong :class="{ 'chkrootkit-signal-number': run.signal_count > 0 }">{{ run.signal_count }}</strong></td>
                <td class="num">{{ run.incomplete_count }}</td>
                <td><button type="button" class="btn btn-ghost" :disabled="chkrootkit.selectedLoading.value" @click="openHistoryRun(run)">Abrir</button></td>
              </tr>
              <tr v-if="!chkrootkit.history.value.length"><td colspan="8"><div class="security-empty-state"><strong>Nenhuma execução armazenada</strong><p>O histórico aparecerá após a primeira tentativa de varredura.</p></div></td></tr>
            </tbody>
          </table>
        </div>
      </article>
    </template>
  </section>
</template>
