<script setup lang="ts">
import { computed } from 'vue'
import UiDateTimePicker from '@/shared/ui/UiDateTimePicker.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import {
  formatAlertEndpoint,
  formatAlertTime,
  severityBand,
  severityLabel,
  timeAgo,
  useIdsIps,
} from './useIdsIps'
import type { IdsAlertTimeRange, IdsMode, IdsProfile, IdsTab } from './types'
import './ids-ips.css'

const profileOptions = [
  { value: 'essential', label: 'Essencial', description: 'ET Open; no IPS bloqueia somente severidade crítica.' },
  { value: 'balanced', label: 'Equilibrado', description: 'Mais fontes; no IPS bloqueia severidades crítica e alta.' },
  { value: 'strict', label: 'Rigoroso', description: 'Todas as fontes e categorias de ataque de alta confiança.' },
  { value: 'custom', label: 'Personalizado', description: 'Fontes manuais com política de bloqueio equilibrada.' },
] satisfies readonly UiSelectOption[]
const severityOptions = [
  { value: 'all', label: 'Todas as severidades' },
  { value: 'high', label: 'Alta' }, { value: 'medium', label: 'Média' },
  { value: 'low', label: 'Baixa' },
] satisfies readonly UiSelectOption[]
const actionOptions = [
  { value: 'all', label: 'Todos os vereditos' },
  { value: 'blocked', label: 'Bloqueados' }, { value: 'allowed', label: 'Somente alertados' },
] satisfies readonly UiSelectOption[]
const pageLimitOptions = [10, 20, 50].map((value) => ({ value, label: `${value} por página` }))
const alertTimeRangeOptions = [
  { value: '15', label: 'Últimos 15 minutos' },
  { value: '60', label: 'Última 1 hora' },
  { value: '360', label: 'Últimas 6 horas' },
  { value: '1440', label: 'Últimas 24 horas' },
  { value: '10080', label: 'Últimos 7 dias' },
  { value: 'custom', label: 'Período personalizado' },
] satisfies readonly UiSelectOption[]

const ids = useIdsIps()
const {
  overview, config, activeTab, loading, loaded, loadError, busy, formError,
  homeNetworksText, alertSearch, alertSeverity, alertAction, alertPage, alertLimit,
  alertTimeRange, alertCustomFrom, alertCustomTo, alertHistory, latestAlerts,
  alertsLoading, alertsLoaded, alertsError,
  running, serviceLabel, servicePillClass, enabledSources, blockedRecent,
  modeContext, operationLabel, filteredAlerts, visibleAlerts, alertPages,
  alertPeriodLabel, alertPageRange,
  toastVisible, toastMessage, toastTone,
  loadOverview, loadAlerts, setAlertTimeRange, setAlertCustomFrom, setAlertCustomTo,
  saveConfiguration, startSuricata, stopSuricata,
  toggleSource, updateSources, selectTab, exportAlerts,
} = ids

const modeOptions = computed<readonly UiSelectOption[]>(() => [
  { value: 'ids', label: 'IDS — somente detectar', description: 'AF_PACKET passivo; não altera o tráfego.' },
  {
    value: 'ips',
    label: overview.value.runtime.nfq_supported ? 'IPS — detectar e bloquear' : 'IPS — NFQUEUE indisponível',
    description: overview.value.runtime.nfq_supported
      ? 'NFQUEUE inline com bypass se o processo falhar.'
      : 'A compilação instalada do Suricata não oferece suporte NFQUEUE.',
    disabled: !overview.value.runtime.nfq_supported,
  },
])

const profilePolicyLabel = computed(() => config.mode === 'ids'
  ? 'IDS: ações originais preservadas, sem bloqueio'
  : ({
      essential: 'Críticas → drop',
      balanced: 'Críticas e altas → drop',
      strict: 'Críticas, altas e ataques de alta confiança → drop',
      custom: 'Críticas e altas → drop',
    } as Record<IdsProfile, string>)[config.profile])

const interfaceOptions = computed(() => overview.value.runtime.interfaces.map((name) => ({
  value: name, label: name,
  description: name === config.interface ? 'Interface monitorada atualmente' : 'Interface disponível no kernel',
})))

function setMode(value: UiSelectValue) {
  if (value === 'ips' && !overview.value.runtime.nfq_supported) return
  config.mode = value as IdsMode
}
function setProfile(value: UiSelectValue) { config.profile = value as IdsProfile }
function setInterface(value: UiSelectValue) { config.interface = String(value) }
function setSeverity(value: UiSelectValue) { alertSeverity.value = String(value) }
function setAction(value: UiSelectValue) { alertAction.value = String(value) }
function setLimit(value: UiSelectValue) { alertLimit.value = Number(value) }
function setTimeRange(value: UiSelectValue) { setAlertTimeRange(value as IdsAlertTimeRange) }
function tab(tab: IdsTab) { selectTab(tab) }
</script>

<template>
  <div id="page-idsips" class="page ids-page" data-native-view="idsips" data-feature-status="partial" :aria-busy="Boolean(busy) || alertsLoading">
    <div class="tabs ids-tabs" role="tablist" aria-label="Seções do IDS e IPS">
      <button v-for="item in ([['overview', 'Visão geral'], ['config', 'Configuração'], ['rules', 'Regras'], ['alerts', 'Alertas']] as const)" :key="item[0]" type="button" :class="['tab', { active: activeTab === item[0] }]" role="tab" :aria-selected="activeTab === item[0]" @click="tab(item[0])">{{ item[1] }}</button>
    </div>

    <div class="ids-actionbar">
      <div class="ids-service-summary">
        <span id="ids-status-dot" :class="['ids-live-dot', { active: running, failed: overview.runtime.service_status === 'failed' }]"></span>
        <div><strong>Suricata <span class="ids-version">{{ overview.runtime.version || 'não detectado' }}</span></strong><span>{{ modeContext }}</span></div>
      </div>
      <div class="ids-action-buttons">
        <span v-if="operationLabel" class="ids-operation-chip"><i aria-hidden="true"></i>{{ operationLabel }}</span>
        <button type="button" class="btn btn-ghost" :disabled="loading || Boolean(busy)" @click="loadOverview(false)">{{ loading ? 'Lendo…' : 'Atualizar' }}</button>
        <button v-if="!running" id="ids-start-btn" type="button" class="btn btn-primary" :disabled="Boolean(busy) || !overview.runtime.installed || (config.mode === 'ips' && !overview.runtime.nfq_supported)" @click="startSuricata">{{ busy === 'start' ? 'Iniciando…' : 'Iniciar proteção' }}</button>
        <button v-else id="ids-stop-btn" type="button" class="btn btn-danger" :disabled="Boolean(busy)" @click="stopSuricata">{{ busy === 'stop' ? 'Parando…' : 'Parar Suricata' }}</button>
      </div>
    </div>

    <section v-if="activeTab === 'overview' || activeTab === 'alerts'" class="ids-periodbar" aria-label="Período dos eventos IDS e IPS">
      <div><span>Período dos eventos</span><small>{{ alertPeriodLabel }} · {{ alertHistory.period_total.toLocaleString('pt-BR') }} ocorrência(s) no EVE</small></div>
      <div class="ids-period-fields">
        <UiSelect :model-value="alertTimeRange" :options="alertTimeRangeOptions" compact aria-label="Selecionar período dos alertas" @update:model-value="setTimeRange" />
        <template v-if="alertTimeRange === 'custom'">
          <UiDateTimePicker id="ids-alert-from" :model-value="alertCustomFrom" aria-label="Data e hora inicial dos alertas" @update:model-value="setAlertCustomFrom" />
          <span class="ids-period-separator">até</span>
          <UiDateTimePicker id="ids-alert-to" :model-value="alertCustomTo" aria-label="Data e hora final dos alertas" @update:model-value="setAlertCustomTo" />
        </template>
        <button type="button" class="btn btn-ghost" :disabled="alertsLoading" @click="loadAlerts">{{ alertsLoading ? 'Lendo EVE…' : 'Atualizar eventos' }}</button>
      </div>
    </section>

    <div v-if="loadError" class="ids-alert ids-alert-error"><strong>Estado indisponível</strong><span>{{ loadError }}</span></div>
    <div v-if="alertsError" class="ids-alert ids-alert-error"><strong>Histórico EVE indisponível</strong><span>{{ alertsError }}</span></div>
    <div id="ids-resource-warn"><div v-for="warning in overview.warnings" :key="warning" class="ids-alert ids-alert-warning"><strong>Atenção</strong><span>{{ warning }}</span></div></div>
    <span id="ids-mode-val" hidden>{{ config.mode.toUpperCase() }}</span>

    <section v-show="activeTab === 'overview'" class="ids-tab-pane">
      <div class="stats-strip ids-stats-strip">
        <div class="stat-cell"><div class="stat-label">Serviço</div><div id="ids-svc-pill" :class="servicePillClass">{{ serviceLabel }}</div><span id="ids-svc-uptime">telemetria em tempo real</span></div>
        <div class="stat-cell"><div class="stat-label">Operação</div><div class="stat-val">{{ config.mode.toUpperCase() }}</div><span>{{ overview.runtime.operating_mode === 'gateway' ? 'Gateway' : 'Host' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Regras carregadas</div><div class="stat-val num">{{ overview.runtime.rule_count.toLocaleString('pt-BR') }}</div><span>{{ overview.runtime.blocking_rule_count.toLocaleString('pt-BR') }} {{ config.mode === 'ips' ? 'bloqueante(s)' : 'drop/reject passiva(s)' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Alertas no período</div><div id="ids-alerts-today" class="stat-val warn num">{{ alertHistory.period_total.toLocaleString('pt-BR') }}</div><span>{{ alertPeriodLabel }}</span></div>
        <div class="stat-cell"><div class="stat-label">Bloqueios recentes</div><div class="stat-val err num">{{ blockedRecent.toLocaleString('pt-BR') }}</div><span>{{ config.mode === 'ips' ? 'ação inline confirmada' : 'IDS não bloqueia' }}</span></div>
      </div>

      <div class="ids-overview-grid">
        <article class="card ids-overview-card">
          <div class="card-header"><span class="card-title">Postura de proteção</span><span :class="servicePillClass">{{ running ? `${config.mode.toUpperCase()} ativo` : 'parado' }}</span></div>
          <div class="card-body ids-facts">
            <div><span>Perfil</span><strong>{{ ({ essential: 'Essencial', balanced: 'Equilibrado', strict: 'Rigoroso', custom: 'Personalizado' } as Record<string, string>)[config.profile] }}</strong></div>
            <div><span>Interface</span><code>{{ config.interface || 'não definida' }}</code></div>
            <div><span>HOME_NET</span><strong>{{ config.home_networks.length }} rede(s)</strong></div>
            <div><span>Inicialização</span><strong>{{ config.autostart ? 'automática' : 'manual' }}</strong></div>
          </div>
          <footer><button type="button" class="btn btn-ghost" @click="tab('config')">Revisar configuração</button></footer>
        </article>

        <article class="card ids-overview-card">
          <div class="card-header"><span class="card-title">Saúde operacional</span><span :class="['pill', overview.runtime.config_valid ? 'pill-ok' : 'pill-warn']">{{ overview.runtime.config_valid ? 'configuração presente' : 'requer atenção' }}</span></div>
          <div class="card-body ids-health-list">
            <div><span :class="['ids-check', { ok: overview.runtime.installed }]">{{ overview.runtime.installed ? '✓' : '!' }}</span><div><strong>Binário Suricata</strong><span>{{ overview.runtime.installed ? `Instalado ${overview.runtime.version || ''}` : 'Não encontrado no sistema' }}</span></div></div>
            <div><span :class="['ids-check', { ok: overview.runtime.nfq_supported }]">{{ overview.runtime.nfq_supported ? '✓' : '!' }}</span><div><strong>Capacidade NFQUEUE</strong><span>{{ overview.runtime.nfq_supported ? 'IDS e IPS disponíveis' : 'Somente IDS disponível nesta compilação' }}</span></div></div>
            <div><span :class="['ids-check', { ok: overview.runtime.rule_count > 0 }]">{{ overview.runtime.rule_count > 0 ? '✓' : '!' }}</span><div><strong>Base de assinaturas</strong><span>{{ overview.runtime.rule_count ? `${overview.runtime.rule_count.toLocaleString('pt-BR')} regras reais` : 'Atualização necessária' }}</span></div></div>
            <div><span :class="['ids-check', { ok: overview.runtime_available }]">{{ overview.runtime_available ? '✓' : '!' }}</span><div><strong>Net-Daemon</strong><span>{{ overview.runtime_available ? 'Telemetria confirmada' : 'Sem confirmação de estado' }}</span></div></div>
          </div>
        </article>
      </div>

      <div class="card ids-recent-card">
        <div class="card-header"><span class="card-title">Últimos alertas</span><button type="button" class="btn btn-ghost" @click="tab('alerts')">Ver todos</button></div>
        <div id="ids-alert-body" class="ids-mini-alerts">
          <div v-for="alert in latestAlerts" :key="`${alert.timestamp}-${alert.signature_id}-${alert.source_ip}`" class="ids-mini-alert">
            <span :class="['badge', `sev-${severityBand(alert.severity)}`]">{{ severityLabel(alert.severity) }}</span>
            <div><strong>{{ alert.signature }}</strong><span>{{ formatAlertEndpoint(alert.source_ip, alert.source_port) }} → {{ formatAlertEndpoint(alert.dest_ip, alert.dest_port) }}</span></div>
            <time>{{ formatAlertTime(alert.timestamp) }}</time>
          </div>
          <div v-if="alertsLoaded && !latestAlerts.length" class="ids-empty">Nenhum alerta foi encontrado no período selecionado.</div>
        </div>
      </div>
    </section>

    <section v-show="activeTab === 'config'" class="ids-tab-pane">
      <form class="card ids-config-card" @submit.prevent="saveConfiguration">
        <div class="card-header"><div><span class="card-title">Configuração do mecanismo</span><p>O arquivo gerenciado é validado pelo próprio Suricata antes do serviço ser reiniciado.</p></div><span class="pill pill-info">{{ overview.runtime.operating_mode === 'gateway' ? 'Gateway' : 'Host' }}</span></div>
        <div class="card-body ids-config-grid">
          <label class="ids-field"><span>Modo de inspeção</span><UiSelect id="ids-mode-sel" :model-value="config.mode" :options="modeOptions" @update:model-value="setMode" /><small>{{ config.mode === 'ips' ? 'Ativa NFQUEUE somente enquanto o serviço estiver operacional.' : 'Captura passiva; nenhuma fila é inserida no nftables.' }}</small></label>
          <label class="ids-field"><span>Perfil de proteção</span><UiSelect :model-value="config.profile" :options="profileOptions" @update:model-value="setProfile" /><small>{{ profilePolicyLabel }}. Salve e atualize as regras para aplicar a política.</small></label>
          <label class="ids-field"><span>Interface monitorada</span><UiSelect id="ids-iface" :model-value="config.interface" :options="interfaceOptions" :disabled="!interfaceOptions.length" @update:model-value="setInterface" /><small>No IPS, a fila é criada nos hooks do nftables; a interface mantém o contexto de captura/configuração.</small></label>
          <label class="ids-field"><span>Máximo de pacotes pendentes</span><input v-model.number="config.max_pending" type="number" min="256" max="65535" required /><small>1024 é uma base leve. Aumente somente após observar perda ou saturação.</small></label>
          <label class="ids-field ids-field-wide"><span>Redes protegidas — HOME_NET</span><textarea v-model="homeNetworksText" rows="5" placeholder="192.168.0.0/16&#10;10.0.0.0/8&#10;fc00::/7" required></textarea><small>Uma rede CIDR por linha. IPv4 e IPv6 são aceitos.</small></label>
          <label class="ids-check-field ids-field-wide"><input v-model="config.autostart" type="checkbox" /><span><strong>Iniciar com o sistema</strong><small>O Net-Daemon reaplica a configuração e sincroniza a NFQUEUE no boot.</small></span></label>
        </div>
        <div v-if="formError" class="ids-form-error">{{ formError }}</div>
        <footer class="ids-form-footer"><span>Alterar IDS/IPS reinicia o serviço somente se ele já estiver ativo.</span><button id="ids-save-btn" type="submit" class="btn btn-primary" :disabled="Boolean(busy) || !overview.runtime.installed || (config.mode === 'ips' && !overview.runtime.nfq_supported)">{{ busy === 'save' ? 'Validando…' : 'Validar, salvar e aplicar' }}</button></footer>
      </form>
    </section>

    <section v-show="activeTab === 'rules'" class="ids-tab-pane">
      <div class="ids-section-toolbar"><div><small class="ids-section-kicker">ASSINATURAS</small><strong>Fontes curadas de regras</strong><span>As fontes são gerenciadas pelo suricata-update e validadas antes de entrar em produção.</span></div><button type="button" class="btn btn-primary" :disabled="Boolean(busy) || !enabledSources.length" @click="updateSources">{{ busy === 'update-rules' ? 'Baixando e validando…' : 'Atualizar regras selecionadas' }}</button></div>
      <div class="ids-rules-grid">
        <article v-for="source in overview.sources" :key="source.id" :class="['card', 'ids-rule-card', { enabled: source.enabled }]">
          <div class="ids-rule-head"><div><strong>{{ source.name }}</strong><code>{{ source.id }}</code></div><div class="ids-rule-state"><span>{{ source.enabled ? 'Ativa' : 'Inativa' }}</span><UiSwitch :checked="source.enabled" :disabled="Boolean(busy)" :aria-label="`${source.enabled ? 'Desativar' : 'Ativar'} ${source.name}`" @toggle="toggleSource(source.id, $event)" /></div></div>
          <p>{{ source.description }}</p>
          <footer><span class="pill pill-info">{{ source.license }}</span><span :class="source.last_error ? 'ids-source-error' : ''" :title="source.last_error || ''">{{ source.last_error || timeAgo(source.last_updated) }}</span></footer>
        </article>
      </div>
      <div class="ids-rules-note"><strong>Perfil {{ config.profile }} · {{ profilePolicyLabel }}</strong><span>Desativar ou ativar uma fonte muda o perfil para Personalizado. O novo conjunto é montado fora da produção, validado pelo Suricata e só então ativado.</span></div>
    </section>

    <section v-show="activeTab === 'alerts'" class="ids-tab-pane">
      <div class="toolbar ids-alert-toolbar">
        <UiSelect :model-value="alertSeverity" :options="severityOptions" compact aria-label="Filtrar severidade" @update:model-value="setSeverity" />
        <UiSelect :model-value="alertAction" :options="actionOptions" compact aria-label="Filtrar veredito" @update:model-value="setAction" />
        <input v-model="alertSearch" type="search" class="toolbar-search" placeholder="Assinatura, SID, IP, protocolo…" aria-label="Pesquisar alertas" />
        <button type="button" class="btn btn-ghost" :disabled="!filteredAlerts.length" @click="exportAlerts">Exportar página</button>
      </div>
      <div class="card ids-alert-table-card">
        <div class="ids-table-scroll"><table class="tbl ids-alert-table"><thead><tr><th>Data</th><th>Severidade / ação</th><th>Assinatura</th><th>Origem</th><th>Destino</th><th>Protocolo</th></tr></thead><tbody>
          <tr v-for="alert in visibleAlerts" :key="`${alert.timestamp}-${alert.signature_id}-${alert.source_ip}-${alert.dest_ip}`"><td><time>{{ formatAlertTime(alert.timestamp) }}</time><div class="ids-cell-sub">{{ alert.interface || 'interface não informada' }}</div></td><td><span :class="['badge', `sev-${severityBand(alert.severity)}`]">{{ severityLabel(alert.severity) }}</span><div><span :class="['badge', alert.action === 'blocked' ? 'badge-drop' : 'badge-alert']">{{ alert.action === 'blocked' ? 'Bloqueado' : 'Alertado' }}</span></div></td><td><strong>{{ alert.signature }}</strong><div class="ids-cell-sub">SID {{ alert.signature_id }} · {{ alert.category || 'sem categoria' }}</div></td><td><code>{{ formatAlertEndpoint(alert.source_ip, alert.source_port) }}</code></td><td><code>{{ formatAlertEndpoint(alert.dest_ip, alert.dest_port) }}</code></td><td><strong>{{ alert.app_protocol || alert.protocol || '—' }}</strong><div class="ids-cell-sub">{{ alert.protocol }}</div></td></tr>
          <tr v-if="alertsLoaded && !visibleAlerts.length"><td colspan="6" class="ids-empty">Nenhum alerta corresponde ao período e aos filtros.</td></tr>
        </tbody></table></div>
        <footer class="ids-pagination"><span>{{ alertPageRange }} · {{ alertHistory.period_total.toLocaleString('pt-BR') }} no período</span><div><button type="button" class="btn btn-ghost" :disabled="alertPage <= 1 || alertsLoading" @click="alertPage--">‹</button><span class="num">{{ alertPage }} / {{ alertPages }}</span><button type="button" class="btn btn-ghost" :disabled="alertPage >= alertPages || alertsLoading" @click="alertPage++">›</button><UiSelect :model-value="alertLimit" :options="pageLimitOptions" compact aria-label="Alertas por página" @update:model-value="setLimit" /></div></footer>
      </div>
      <p class="ids-eve-note">“Bloqueado” usa o veredito final do evento EVE quando disponível; em versões sem esse campo, o SECENTRAL utiliza a ação da assinatura. “Alertado” confirma a detecção, não um bloqueio.</p>
    </section>

    <div :class="['toast', toastTone, { show: toastVisible }]" role="status" aria-live="polite">{{ toastMessage }}</div>
  </div>
</template>
