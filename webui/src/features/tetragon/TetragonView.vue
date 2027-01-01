<script setup lang="ts">
import { computed, ref } from 'vue'

import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import {
  tetragonCategoryLabels,
  tetragonCoverageAreas,
  tetragonDataBoundary,
  tetragonIntegrityTargets,
  tetragonModeDescriptions,
  tetragonManagedPolicies,
  tetragonScopeItems,
} from './tetragon.catalog'
import { useTetragon } from './useTetragon'
import type { TetragonCategory, TetragonMode, TetragonTab } from './types'
import './tetragon.css'

const tetragon = useTetragon()

// ── Category select ──────────────────────────────────────────────────────────
const categoryOptions = Object.entries(tetragonCategoryLabels).map(
  ([value, label]) => ({ value, label }),
) satisfies UiSelectOption[]

// ── Tabs ─────────────────────────────────────────────────────────────────────
const tabs: Array<{ id: TetragonTab; label: string }> = [
  { id: 'overview',  label: 'Status' },
  { id: 'events',    label: 'Eventos' },
  { id: 'integrity', label: 'Integridade' },
  { id: 'policies',  label: 'Políticas' },
  { id: 'scope',     label: 'Diagnóstico' },
]

// ── Operating mode ──────────────────────────────────────────────────────────
// The selector is now a real desired-state control. Saving delegates to the
// same Settings backend that validates Host/Gateway interface assignments and
// reconciles the privileged Net-Daemon.
const modeConfirmOpen = ref(false)
const modeDescription = computed(() => tetragonModeDescriptions[tetragon.modeCandidate.value])
const modeLabel = computed(() =>
  tetragon.overview.value.runtime.operating_mode === 'gateway' ? 'GATEWAY' : 'HOST',
)

function policyStatus(id: string) {
  return tetragon.overview.value.policies.find((policy) => policy.id === id)
}

const sensitivePathPolicy = computed(() => policyStatus('observe-sensitive-paths'))
const privilegePolicy = computed(() => policyStatus('observe-privilege-change'))
const integritySignals = computed(() => {
  const counts = { file: 0, privilege: 0, ebpf: 0, total: 0 }
  for (const event of tetragon.eventPage.value.events) {
    counts.total += 1
    if (event.category === 'file') counts.file += 1
    if (event.category === 'privilege') counts.privilege += 1
    if (event.category === 'ebpf') counts.ebpf += 1
  }
  return counts
})

function requestModeApply() {
  if (!tetragon.modeDirty.value || tetragon.modeBusy.value || !tetragon.session.canAdmin.value) return
  modeConfirmOpen.value = true
}

async function confirmModeApply() {
  modeConfirmOpen.value = false
  await tetragon.applyOperatingMode()
}

function openNetworkConfiguration() {
  window.location.hash = '/network'
}

// ── Events helpers ───────────────────────────────────────────────────────────
const eventLogLabel = computed(() =>
  tetragon.eventPage.value.log_available
    ? `${tetragon.eventPage.value.events.length} evento(s) lido(s)`
    : 'Aguardando log',
)

function setCategory(value: UiSelectValue) {
  tetragon.eventCategory.value = value as TetragonCategory
}
</script>

<template>
  <div
    id="page-tetragon"
    class="page tetragon-page"
    data-native-view="tetragon"
    data-feature-status="completed"
    :aria-busy="tetragon.overviewLoading.value || tetragon.eventsLoading.value"
  >
    <!-- ── Hero ──────────────────────────────────────────────────────────── -->
    <section class="tetragon-hero security-section-heading" aria-labelledby="tetragon-heading">
      <div>
        <div class="tetragon-eyebrow security-eyebrow">Módulo opcional · Segurança de runtime</div>
        <h1 id="tetragon-heading">Tetragon eBPF</h1>
        <p>
          Visibilidade de processos, integridade do sistema e sinais do
          kernel para os modos Host e Gateway.
        </p>
      </div>
      <div class="tetragon-hero-actions security-section-actions">
        <span :class="tetragon.statusPillClass.value">{{ tetragon.serviceLabel.value }}</span>
        <span class="pill pill-info">{{ modeLabel }}</span>
        <button
          type="button"
          class="btn btn-ghost"
          :disabled="tetragon.overviewLoading.value"
          @click="tetragon.loadOverview()"
        >
          {{ tetragon.overviewLoading.value ? 'Atualizando…' : 'Atualizar' }}
        </button>
        <button
          v-if="!tetragon.running.value"
          type="button"
          class="btn btn-primary"
          :disabled="Boolean(tetragon.serviceBusy.value) || !tetragon.overview.value.runtime.installed || !tetragon.session.canAdmin.value"
          @click="tetragon.controlService('start')"
        >
          {{ tetragon.serviceBusy.value === 'start' ? 'Iniciando…' : 'Iniciar observação' }}
        </button>
        <template v-else>
          <button
            type="button"
            class="btn btn-ghost"
            :disabled="Boolean(tetragon.serviceBusy.value) || !tetragon.session.canAdmin.value"
            @click="tetragon.controlService('restart')"
          >
            {{ tetragon.serviceBusy.value === 'restart' ? 'Reiniciando…' : 'Reiniciar' }}
          </button>
          <button
            type="button"
            class="btn btn-danger"
            :disabled="Boolean(tetragon.serviceBusy.value) || !tetragon.session.canAdmin.value"
            @click="tetragon.controlService('stop')"
          >
            {{ tetragon.serviceBusy.value === 'stop' ? 'Parando…' : 'Parar Tetragon' }}
          </button>
        </template>
      </div>
    </section>

    <!-- ── Alerts / toasts ───────────────────────────────────────────────── -->
    <div v-if="tetragon.overviewError.value" class="security-alert err" role="alert">
      <strong>Estado indisponível</strong>
      <span>{{ tetragon.overviewError.value }}</span>
    </div>
    <div
      v-for="warning in tetragon.overview.value.warnings"
      :key="warning"
      class="security-alert warn"
    >
      <strong>Atenção</strong><span>{{ warning }}</span>
    </div>
    <div
      v-if="tetragon.toastVisible.value"
      :class="['security-alert', tetragon.toastTone.value]"
    >
      <strong>{{ tetragon.toastTone.value === 'ok' ? 'Concluído' : 'Atenção' }}</strong>
      <span>{{ tetragon.toastMessage.value }}</span>
    </div>
    <div v-if="!tetragon.session.canAdmin.value" class="security-alert info" role="status">
      <strong>Operação somente leitura</strong>
      <span>Seu perfil pode consultar runtime, eventos, integridade e políticas. Alterar modo, serviço, diagnósticos e políticas Tetragon exige Administrador.</span>
    </div>

    <!-- ── Mode panel ────────────────────────────────────────────────────── -->
    <section class="tetragon-mode-panel" aria-labelledby="tetragon-mode-title">
      <div class="tetragon-mode-copy">
        <span id="tetragon-mode-title" class="tetragon-section-kicker">
          Contexto de proteção
        </span>
        <strong>{{ modeDescription.title }}</strong>
        <p>{{ modeDescription.summary }}</p>
      </div>
      <div
        class="tetragon-mode-buttons"
        role="group"
        aria-label="Modo operacional do SECENTRAL"
      >
        <button
          type="button"
          :class="{ active: tetragon.modeCandidate.value === 'host' }"
          :aria-pressed="tetragon.modeCandidate.value === 'host'"
          :disabled="tetragon.modeBusy.value || !tetragon.session.canAdmin.value"
          @click="tetragon.modeCandidate.value = 'host'"
        >
          Host
        </button>
        <button
          type="button"
          :class="{ active: tetragon.modeCandidate.value === 'gateway' }"
          :aria-pressed="tetragon.modeCandidate.value === 'gateway'"
          :disabled="tetragon.modeBusy.value || !tetragon.session.canAdmin.value"
          @click="tetragon.modeCandidate.value = 'gateway'"
        >
          Gateway
        </button>
      </div>
      <div class="tetragon-mode-apply">
        <span v-if="tetragon.modeNetworkWarning.value" class="security-inline-warning">
          {{ tetragon.modeNetworkWarning.value }}
          <button type="button" class="btn btn-ghost" @click="openNetworkConfiguration">Abrir Rede</button>
        </span>
        <button
          type="button"
          class="btn btn-primary"
          :disabled="!tetragon.modeDirty.value || tetragon.modeBusy.value || !tetragon.session.canAdmin.value"
          @click="requestModeApply"
        >
          {{ tetragon.modeBusy.value ? 'Aplicando…' : 'Aplicar modo' }}
        </button>
      </div>
    </section>

    <!-- ── Tabs ──────────────────────────────────────────────────────────── -->
    <div class="tabs tetragon-tabs" role="tablist" aria-label="Seções Tetragon">
      <button
        v-for="tab in tabs"
        :id="`tetragon-tab-${tab.id}`"
        :key="tab.id"
        type="button"
        :class="['tab', { active: tetragon.activeTab.value === tab.id }]"
        role="tab"
        :aria-selected="tetragon.activeTab.value === tab.id"
        :aria-controls="`tetragon-panel-${tab.id}`"
        @click="tetragon.selectTab(tab.id)"
      >
        {{ tab.label }}
      </button>
    </div>

    <!-- ════════════════════════════════════════════════════════════════════
         TAB: Visão Geral
    ════════════════════════════════════════════════════════════════════════ -->
    <section
      id="tetragon-panel-overview"
      v-show="tetragon.activeTab.value === 'overview'"
      role="tabpanel"
      aria-labelledby="tetragon-tab-overview"
    >
      <!-- Status strip -->
      <div class="stats-strip tetragon-status-strip">
        <div class="stat-cell">
          <div class="stat-label">Serviço</div>
          <div :class="tetragon.statusPillClass.value">{{ tetragon.serviceLabel.value }}</div>
          <span>{{ tetragon.overview.value.runtime.version || 'versão não detectada' }}</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Inicialização</div>
          <div class="stat-val">
            {{ tetragon.overview.value.runtime.service_enabled ? 'No boot' : 'Manual' }}
          </div>
          <span>O SECENTRAL não ativa este módulo automaticamente.</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Socket local</div>
          <div
            :class="[
              'stat-val',
              { warn: !tetragon.overview.value.runtime.socket_available },
            ]"
          >
            {{ tetragon.overview.value.runtime.socket_available ? 'Disponível' : 'Ausente' }}
          </div>
          <span>Permanece privado no appliance.</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Log de eventos</div>
          <div
            :class="[
              'stat-val',
              { warn: !tetragon.overview.value.runtime.event_log_ready },
            ]"
          >
            {{ tetragon.overview.value.runtime.event_log_ready ? 'Pronto' : 'Aguardando' }}
          </div>
          <span>{{ eventLogLabel }}</span>
        </div>
      </div>

      <!-- Compatibility + Diagnostic grid -->
      <div class="tetragon-overview-grid">
        <!-- Left: eBPF coverage areas -->
        <article class="card">
          <div class="card-header">
            <span class="card-title">Cobertura de observabilidade</span>
            <span class="pill pill-info">
              {{ tetragon.modeCandidate.value === 'host' ? 'HOST' : 'GATEWAY' }}
            </span>
          </div>
          <div class="card-body tetragon-coverage-grid">
            <article
              v-for="area in tetragonCoverageAreas"
              :key="area.key"
              class="tetragon-coverage-card"
            >
              <div class="tetragon-coverage-heading">
                <span :class="['tetragon-signal-dot', area.key]"></span>
                <strong>{{ area.label }}</strong>
                <code>{{ area.signal }}</code>
              </div>
              <p>{{ area.description }}</p>
            </article>
          </div>
        </article>

        <!-- Right: sensor health + diagnostic -->
        <div style="display: grid; gap: 12px; align-content: start;">
          <!-- Sensor health -->
          <article class="card">
            <div class="card-header">
              <span class="card-title">Saúde do sensor</span>
              <span
                :class="[
                  'pill',
                  tetragon.running.value
                    ? 'pill-ok'
                    : tetragon.overview.value.runtime.installed
                      ? 'pill-gray'
                      : 'pill-gray',
                ]"
              >
                {{
                  tetragon.running.value
                    ? 'ATIVO'
                    : tetragon.overview.value.runtime.installed
                      ? 'PARADO'
                      : 'AGUARDANDO'
                }}
              </span>
            </div>
            <div class="card-body tetragon-health-list">
              <div>
                <span>Compatibilidade do kernel</span>
                <strong>
                  {{
                    tetragon.overview.value.compatibility.length
                      ? tetragon.overview.value.compatibility.every(
                          (c) => c.status === 'pass',
                        )
                        ? 'Confirmada'
                        : 'Revisar'
                      : 'Executar diagnóstico'
                  }}
                </strong>
              </div>
              <div>
                <span>Socket gRPC local</span>
                <strong>
                  {{
                    tetragon.overview.value.runtime.socket_available
                      ? 'Disponível'
                      : 'Ausente'
                  }}
                </strong>
              </div>
              <div>
                <span>Log de eventos</span>
                <strong>
                  {{
                    tetragon.overview.value.runtime.event_log_ready
                      ? 'Pronto'
                      : '—'
                  }}
                </strong>
              </div>
              <div>
                <span>Versão detectada</span>
                <strong>{{ tetragon.overview.value.runtime.version || '—' }}</strong>
              </div>
              <button
                type="button"
                class="btn"
                :disabled="tetragon.probeBusy.value || !tetragon.overview.value.tetra_available || !tetragon.session.canAdmin.value"
                @click="tetragon.runProbe(false)"
              >
                {{ tetragon.probeBusy.value ? 'Executando…' : 'Verificar configuração' }}
              </button>
              <button
                type="button"
                class="btn btn-ghost"
                :disabled="tetragon.probeBusy.value || !tetragon.overview.value.tetra_available || !tetragon.session.canAdmin.value"
                @click="tetragon.runProbe(true)"
              >
                {{ tetragon.probeBusy.value ? 'Executando…' : 'Teste eBPF temporário' }}
              </button>
            </div>
          </article>

          <!-- Compatibility checks (collapsed list) -->
          <article v-if="tetragon.overview.value.compatibility.length" class="card">
            <div class="card-header">
              <span class="card-title">Compatibilidade eBPF</span>
              <span class="pill pill-info">MEDIÇÃO LOCAL</span>
            </div>
            <div class="card-body tetragon-check-list">
              <div
                v-for="check in tetragon.overview.value.compatibility"
                :key="check.id"
                class="tetragon-check-row"
              >
                <span :class="['tetragon-check-dot', check.status]">
                  {{ check.status === 'pass' ? '✓' : check.status === 'fail' ? '!' : '•' }}
                </span>
                <div>
                  <strong>{{ check.label }}</strong>
                  <span>{{ check.detail }}</span>
                </div>
                <small>
                  {{
                    check.status === 'pass'
                      ? 'pronto'
                      : check.status === 'fail'
                        ? 'bloqueia'
                        : check.status === 'warning'
                          ? 'revisar'
                          : 'indefinido'
                  }}
                </small>
              </div>
            </div>
          </article>
        </div>
      </div>

      <!-- Probe result card -->
      <article v-if="tetragon.probe.value" class="card tetragon-probe-card">
        <div class="card-header">
          <span class="card-title">Resultado do último diagnóstico</span>
          <time>{{ tetragon.formatTime(tetragon.probe.value.observed_at) }}</time>
        </div>
        <div class="card-body tetragon-probe-results">
          <div>
            <strong>Configuração do kernel</strong>
            <span
              :class="
                tetragon.probe.value.config.success ? 'pill pill-ok' : 'pill pill-warn'
              "
            >
              {{ tetragon.probe.value.config.success ? 'CONFIRMADA' : 'REVISAR' }}
            </span>
            <pre>{{ tetragon.probe.value.config.output.join('\n') || 'Sem saída.' }}</pre>
          </div>
          <div v-if="tetragon.probe.value.runtime">
            <strong>Teste eBPF temporário</strong>
            <span
              :class="
                tetragon.probe.value.runtime.success ? 'pill pill-ok' : 'pill pill-warn'
              "
            >
              {{ tetragon.probe.value.runtime.success ? 'CONFIRMADO' : 'REVISAR' }}
            </span>
            <pre>
              {{ tetragon.probe.value.runtime.output.join('\n') || 'Sem saída.' }}
            </pre>
          </div>
        </div>
      </article>

      <!-- Layer responsibility card -->
      <div class="card tetragon-scope-card" style="margin-top: 0;">
        <div class="card-header">
          <span class="card-title">Responsabilidade de cada camada</span>
        </div>
        <div class="card-body tetragon-layer-grid">
          <div class="tetragon-layer runtime">
            <span>RUNTIME</span>
            <strong>Tetragon</strong>
            <p>Processos, arquivos, privilégios, módulos e sockets locais.</p>
          </div>
          <div class="tetragon-layer network">
            <span>REDE</span>
            <strong>Suricata</strong>
            <p>Detecção e prevenção por assinatura no tráfego de pacotes.</p>
          </div>
          <div class="tetragon-layer enforcement">
            <span>FIREWALL</span>
            <strong>nftables</strong>
            <p>Política de filtragem, NAT e aplicação das decisões de rede.</p>
          </div>
        </div>
        <div class="tetragon-boundary-note">
          {{ modeDescription.boundary }}
        </div>
      </div>
    </section>

    <!-- ════════════════════════════════════════════════════════════════════
         TAB: Eventos (real, ao vivo)
    ════════════════════════════════════════════════════════════════════════ -->
    <section
      id="tetragon-panel-events"
      v-show="tetragon.activeTab.value === 'events'"
      role="tabpanel"
      aria-labelledby="tetragon-tab-events"
    >
      <div class="tetragon-events-note">
        Eventos reais normalizados do log JSON atual. Argumentos são limitados e passam
        por redação antes da exibição.
      </div>
      <div v-if="tetragon.eventsError.value" class="security-alert err" role="alert">
        <strong>Eventos indisponíveis</strong>
        <span>{{ tetragon.eventsError.value }}</span>
      </div>
      <div v-if="tetragon.eventPage.value.warning" class="security-alert warn">
        <strong>Atenção</strong>
        <span>{{ tetragon.eventPage.value.warning }}</span>
      </div>
      <div class="toolbar tetragon-event-toolbar">
        <input
          v-model="tetragon.eventSearch.value"
          type="search"
          placeholder="Filtrar processo, tipo ou detalhe…"
          aria-label="Filtrar eventos Tetragon"
        />
        <UiSelect
          id="tetragon-event-category"
          :model-value="tetragon.eventCategory.value"
          :options="categoryOptions"
          class="tetragon-event-category"
          compact
          aria-label="Categoria de evento Tetragon"
          @update:model-value="setCategory"
        />
        <span class="pill pill-gray">{{ tetragon.filteredEvents.value.length }} evento(s)</span>
        <button
          type="button"
          class="btn btn-ghost"
          :disabled="tetragon.eventsLoading.value"
          @click="tetragon.loadEvents()"
        >
          {{ tetragon.eventsLoading.value ? 'Lendo…' : 'Atualizar eventos' }}
        </button>
      </div>
      <div class="card tetragon-events-card">
        <div class="tetragon-table-wrap">
          <table class="tetragon-events-table">
            <thead>
              <tr>
                <th>Horário</th>
                <th>Categoria</th>
                <th>Tipo</th>
                <th>Processo</th>
                <th>Detalhe redigido</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="event in tetragon.filteredEvents.value"
                :key="`${event.timestamp}-${event.event_type}-${event.pid || ''}-${event.detail || ''}`"
              >
                <td class="num">{{ tetragon.formatTime(event.timestamp) }}</td>
                <td>
                  <span :class="['tetragon-event-kind', `kind-${event.category}`]">
                    {{ tetragonCategoryLabels[event.category] }}
                  </span>
                </td>
                <td><code>{{ event.event_type }}</code></td>
                <td class="tetragon-process-cell">
                  <span>{{ event.process || 'não informado' }}</span>
                  <small v-if="event.pid">
                    PID {{ event.pid
                    }}<template v-if="event.uid !== undefined"> · UID {{ event.uid }}</template>
                  </small>
                </td>
                <td class="tetragon-detail-cell">
                  {{ event.detail || 'Sem detalhe exportado pelo Tetragon.' }}
                </td>
              </tr>
              <tr
                v-if="
                  !tetragon.eventsLoading.value &&
                  tetragon.filteredEvents.value.length === 0
                "
              >
                <td colspan="5" class="tetragon-empty-state">
                  {{
                    tetragon.eventPage.value.log_available
                      ? 'Nenhum evento corresponde ao filtro atual.'
                      : 'O Tetragon ainda não publicou um log JSON nesta máquina.'
                  }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- ════════════════════════════════════════════════════════════════════
         TAB: Integridade
    ════════════════════════════════════════════════════════════════════════ -->
    <section
      id="tetragon-panel-integrity"
      v-show="tetragon.activeTab.value === 'integrity'"
      role="tabpanel"
      aria-labelledby="tetragon-tab-integrity"
    >
      <div class="stats-strip tetragon-integrity-stats">
        <div class="stat-cell">
          <div class="stat-label">Eventos na janela</div>
          <div class="stat-val num">{{ integritySignals.total }}</div>
          <span>{{ tetragon.eventPage.value.since_minutes }} min de log normalizado</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Arquivos</div>
          <div class="stat-val num">{{ integritySignals.file }}</div>
          <span>eventos classificados como arquivo</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Privilégios</div>
          <div class="stat-val num">{{ integritySignals.privilege }}</div>
          <span>mudanças de credencial/capability</span>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Kernel/eBPF</div>
          <div class="stat-val num">{{ integritySignals.ebpf }}</div>
          <span>sinais normalizados do runtime</span>
        </div>
      </div>
      <div v-if="tetragon.eventsError.value" class="security-alert warn" role="status">
        <strong>Telemetria de integridade degradada</strong>
        <span>{{ tetragon.eventsError.value }}</span>
      </div>
      <div class="tetragon-integrity-grid">
        <div class="card">
          <div class="card-header">
            <span class="card-title">Caminhos sensíveis gerenciados</span>
            <span :class="sensitivePathPolicy?.drifted ? 'pill pill-warn' : sensitivePathPolicy?.enabled ? 'pill pill-ok' : 'pill pill-gray'">
              {{ sensitivePathPolicy?.drifted ? 'DRIFT' : sensitivePathPolicy?.enabled ? 'OBSERVANDO' : 'DESATIVADA' }}
            </span>
          </div>
          <div class="card-body tetragon-target-list">
            <article v-for="target in tetragonIntegrityTargets" :key="target.path">
              <code>{{ target.path }}</code>
              <strong>{{ target.purpose }}</strong>
              <span>{{ sensitivePathPolicy?.enabled ? `Coleta ativa: ${target.event}.` : 'Ative “Observar caminhos sensíveis” em Políticas para coletar alterações.' }}</span>
            </article>
          </div>
        </div>
        <div class="card">
          <div class="card-header">
            <span class="card-title">Privilégios e runtime</span>
            <span :class="privilegePolicy?.drifted ? 'pill pill-warn' : privilegePolicy?.enabled ? 'pill pill-ok' : 'pill pill-gray'">
              {{ privilegePolicy?.drifted ? 'DRIFT' : privilegePolicy?.enabled ? 'OBSERVANDO' : 'PARCIAL' }}
            </span>
          </div>
          <div class="card-body tetragon-integrity-checks">
            <div>
              <span class="tetragon-check-index">01</span>
              <p><strong>Capabilities</strong>{{ privilegePolicy?.enabled ? ' Política gerenciada ativa para mudanças de privilégio.' : ' Ative a política de mudanças de privilégio para coleta dedicada.' }}</p>
            </div>
            <div>
              <span class="tetragon-check-index">02</span>
              <p><strong>Eventos reais</strong> {{ integritySignals.privilege + integritySignals.ebpf }} sinal(is) de privilégio/kernel na janela atual.</p>
            </div>
            <div>
              <span class="tetragon-check-index">03</span>
              <p><strong>Atualização</strong> Os números vêm do mesmo log normalizado usado na guia Eventos.</p>
            </div>
            <button type="button" class="btn btn-ghost" :disabled="tetragon.eventsLoading.value" @click="tetragon.loadEvents()">
              {{ tetragon.eventsLoading.value ? 'Atualizando…' : 'Atualizar telemetria' }}
            </button>
          </div>
        </div>
      </div>
    </section>

    <!-- ════════════════════════════════════════════════════════════════════
         TAB: Políticas
    ════════════════════════════════════════════════════════════════════════ -->
    <section
      id="tetragon-panel-policies"
      v-show="tetragon.activeTab.value === 'policies'"
      role="tabpanel"
      aria-labelledby="tetragon-tab-policies"
    >
      <div class="security-alert info">
        <strong>Políticas reais de observabilidade</strong>
        <span>
          Os controles de observação escrevem somente políticas fixas e allowlisted no diretório
          gerenciado do Tetragon. Se o serviço estiver ativo, o Net-Daemon reinicia o Tetragon e
          reverte a alteração caso o reinício falhe. Enforcement automático permanece desabilitado; esta área administra apenas observabilidade.
        </span>
      </div>
      <div class="tetragon-policy-grid">
        <article
          v-for="policy in tetragonManagedPolicies"
          :key="policy.id"
          class="card tetragon-policy-card"
        >
          <div class="card-body">
            <div class="tetragon-policy-heading">
              <span class="pill pill-info">OBSERVAÇÃO</span>
              <UiSwitch
                :checked="Boolean(policyStatus(policy.id)?.enabled)"
                :disabled="
                  !tetragon.session.canAdmin.value ||
                  !tetragon.overview.value.runtime.installed ||
                  Boolean(policyStatus(policy.id)?.drifted) ||
                  Boolean(tetragon.policyBusy.value)
                "
                :aria-label="`${policyStatus(policy.id)?.enabled ? 'Desativar' : 'Ativar'} ${policy.title}`"
                @toggle="tetragon.setPolicy(policy.id, $event)"
              />
            </div>
            <h2>{{ policy.title }}</h2>
            <p>{{ policy.description }}</p>
            <small>
              {{ policyStatus(policy.id)?.detail || 'Estado da política ainda não foi carregado.' }}
            </small>
            <span v-if="policyStatus(policy.id)?.drifted" class="pill pill-warn">DRIFT</span>
          </div>
        </article>
      </div>
    </section>

    <!-- ════════════════════════════════════════════════════════════════════
         TAB: Diagnóstico (compatibilidade, limites e dados)
    ════════════════════════════════════════════════════════════════════════ -->
    <section
      id="tetragon-panel-scope"
      v-show="tetragon.activeTab.value === 'scope'"
      role="tabpanel"
      aria-labelledby="tetragon-tab-scope"
    >
      <article class="card tetragon-diagnostic-card">
        <div class="card-header">
          <div>
            <span class="card-title">Diagnóstico eBPF e runtime</span>
            <small>Verificações locais, sem alterar políticas de enforcement.</small>
          </div>
          <div class="tetragon-diagnostic-actions">
            <button
              type="button"
              class="btn"
              :disabled="tetragon.probeBusy.value || !tetragon.overview.value.tetra_available || !tetragon.session.canAdmin.value"
              @click="tetragon.runProbe(false)"
            >
              {{ tetragon.probeBusy.value ? 'Executando…' : 'Verificar configuração' }}
            </button>
            <button
              type="button"
              class="btn btn-ghost"
              :disabled="tetragon.probeBusy.value || !tetragon.overview.value.tetra_available || !tetragon.session.canAdmin.value"
              @click="tetragon.runProbe(true)"
            >
              {{ tetragon.probeBusy.value ? 'Executando…' : 'Teste eBPF temporário' }}
            </button>
          </div>
        </div>
        <div v-if="tetragon.overview.value.compatibility.length" class="card-body tetragon-check-list">
          <div v-for="check in tetragon.overview.value.compatibility" :key="`diagnostic-${check.id}`" class="tetragon-check-row">
            <span :class="['tetragon-check-dot', check.status]">{{ check.status === 'pass' ? '✓' : check.status === 'fail' ? '!' : '•' }}</span>
            <div><strong>{{ check.label }}</strong><span>{{ check.detail }}</span></div>
            <small>{{ check.status === 'pass' ? 'pronto' : check.status === 'fail' ? 'bloqueia' : check.status === 'warning' ? 'revisar' : 'indefinido' }}</small>
          </div>
        </div>
      </article>

      <article v-if="tetragon.probe.value" class="card tetragon-probe-card">
        <div class="card-header"><span class="card-title">Resultado do último diagnóstico</span><time>{{ tetragon.formatTime(tetragon.probe.value.observed_at) }}</time></div>
        <div class="card-body tetragon-probe-results">
          <div><strong>Configuração do kernel</strong><span :class="tetragon.probe.value.config.success ? 'pill pill-ok' : 'pill pill-warn'">{{ tetragon.probe.value.config.success ? 'CONFIRMADA' : 'REVISAR' }}</span><pre>{{ tetragon.probe.value.config.output.join('\n') || 'Sem saída.' }}</pre></div>
          <div v-if="tetragon.probe.value.runtime"><strong>Teste eBPF temporário</strong><span :class="tetragon.probe.value.runtime.success ? 'pill pill-ok' : 'pill pill-warn'">{{ tetragon.probe.value.runtime.success ? 'CONFIRMADO' : 'REVISAR' }}</span><pre>{{ tetragon.probe.value.runtime.output.join('\n') || 'Sem saída.' }}</pre></div>
        </div>
      </article>

      <div class="tetragon-scope-grid">
        <article
          v-for="item in tetragonScopeItems"
          :key="item.marker"
          class="card tetragon-scope-card"
        >
          <div class="card-body">
            <span>{{ item.marker }}</span>
            <h2>{{ item.title }}</h2>
            <p>{{ item.description }}</p>
          </div>
        </article>
      </div>
      <article class="card tetragon-boundary-card">
        <div class="card-header">
          <span class="card-title">Limites e proteção de dados</span>
        </div>
        <div class="card-body">
          <ul>
            <li v-for="item in tetragonDataBoundary" :key="item">{{ item }}</li>
          </ul>
        </div>
      </article>
    </section>

    <UiConfirmDialog
      id="tetragon-mode-confirm"
      :open="modeConfirmOpen"
      title="Alterar modo operacional"
      :message="`Esta ação altera o SECENTRAL inteiro para o modo ${tetragon.modeCandidate.value === 'gateway' ? 'Gateway' : 'Host'}, reconciliando interfaces e serviços pelo mesmo controlador de Configurações. Deseja continuar?`"
      confirm-label="Aplicar modo"
      cancel-label="Cancelar"
      tone="warning"
      @confirm="confirmModeApply"
      @cancel="modeConfirmOpen = false"
    />
  </div>
</template>
