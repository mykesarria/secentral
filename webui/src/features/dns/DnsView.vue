<script setup lang="ts">
import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { useDns } from './useDns'
import type { DnsBlocklistFormat, DnsEventFilter, DnsUpstreamProfile } from './types'

const eventFilterOptions = [
  { value: 'all', label: 'Todos' },
  { value: 'blocked', label: 'Bloqueados' },
  { value: 'allowed', label: 'Permitidos' },
] satisfies readonly { value: DnsEventFilter; label: string }[]

const eventPageSizeOptions = [
  { value: 10, label: '10 por página' },
  { value: 20, label: '20 por página' },
  { value: 50, label: '50 por página' },
] satisfies readonly UiSelectOption[]

const blocklistFormatOptions = [
  { value: 'auto', label: 'Detectar automaticamente', description: 'Escolhe com segurança entre Unbound, RPZ, ABP/AdGuard, HOSTS, regex e domínios.' },
  { value: 'unbound', label: 'Unbound local-zone', description: 'Importa apenas diretivas local-zone de bloqueio; outras diretivas são ignoradas.' },
  { value: 'rpz', label: 'RPZ nativo', description: 'Preserva QNAME exato, wildcard-only e subtree sem ampliar o escopo.' },
  { value: 'domains', label: 'Domínios exatos', description: 'Uma entrada por linha; *.domínio bloqueia somente descendentes.' },
  { value: 'domains_wildcard', label: 'Domínios wildcard', description: 'Domínio simples representa apex + descendentes; *.domínio continua somente descendentes.' },
  { value: 'hosts', label: 'HOSTS', description: 'Entradas 0.0.0.0/127.0.0.1 permanecem bloqueios exatos.' },
  { value: 'ublock', label: 'ABP / uBlock', description: 'Converte somente regras DNS-equivalentes e mantém exceções/important.' },
  { value: 'adguard', label: 'AdGuard', description: 'Converte somente o subconjunto DNS seguro.' },
  { value: 'regex', label: 'Regex DNS compatível', description: 'Somente expressões reduzíveis exatamente; regras complexas são ignoradas.' },
] satisfies readonly { value: DnsBlocklistFormat; label: string; description: string }[]

const upstreamProfileOptions = [
  {
    value: 'quad9-cf',
    label: 'Quad9 + Cloudflare',
    description: 'Segurança e máxima redundância (DoT)',
  },
  {
    value: 'quad9',
    label: 'Somente Quad9',
    description: 'Foco em privacidade e segurança (DoT)',
  },
  {
    value: 'cf',
    label: 'Somente Cloudflare',
    description: 'Máxima velocidade Anycast (DoT)',
  },
  {
    value: 'google',
    label: 'Google Public DNS',
    description: 'Infraestrutura global robusta (DoT)',
  },
  {
    value: 'opendns',
    label: 'Cisco OpenDNS',
    description: 'Filtragem inteligente de ameaças (DoT)',
  },
  {
    value: 'adguard',
    label: 'AdGuard DNS',
    description: 'Bloqueio integrado de anúncios (DoT)',
  },
  {
    value: 'dnscrypt',
    label: 'DNSCrypt (Curve25519 & dnscrypt-proxy)',
    description: 'Criptografia de curvas elípticas e relays anônimos (porta 5354)',
  },
  {
    value: 'custom',
    label: 'Personalizado',
    description: 'Configuração manual de endereços (IP ou DoT)',
  },
] satisfies readonly UiSelectOption[]

const {
  pageRoot,
  newListNameInput,
  newListInput,
  whitelistField,
  blacklistField,
  activeTab,
  statusError,
  serviceAction,
  servicePresentation,
  serviceBadgeLabel,
  serviceNote,
  serviceStatusLabel,
  serviceIsActive,
  showStartButton,
  showStopButton,
  serviceBusy,
  updateAllBusy,
  queriesLabel,
  hitRateLabel,
  blockedLabel,
  allowedLabel,
  policyDomainsLabel,
  cacheHitsLabel,
  cacheMissesLabel,
  statsError,
  dnsEvents,
  visibleDnsEvents,
  filteredDnsEvents,
  eventFilter,
  eventSearch,
  eventCounts,
  eventPageSize,
  eventCurrentPage,
  eventTotalPages,
  eventPageSummary,
  eventsAvailable,
  eventsLoading,
  eventsReady,
  eventsError,
  formatDnsEventTime,
  upstreamProfile,
  upstreamCustom,
  localDomain,
  domainForward,
  dnssecEnabled,
  dotLanEnabled,
  blockDnsBypass,
  qnameProtections,
  prefetchEnabled,
  serveExpired,
  cacheMinTTL,
  cacheMaxTTL,
  hideIdentity,
  configLoading,
  configSaving,
  configError,
  blocklists,
  blocklistsLoading,
  blocklistsReady,
  blocklistsError,
  blocklistUpdateError,
  newListName,
  newListURL,
  newListFormat,
  addListBusy,
  syncBusy,
  whitelistInput,
  blacklistInput,
  whitelistOverrides,
  blacklistOverrides,
  overridesLoading,
  overridesReady,
  overridesError,
  overrideAddBusy,
  toastVisible,
  toastMessage,
  toastType,
  confirmOpen,
  confirmTitle,
  confirmMessage,
  confirmLabel,
  cancelLabel,
  confirmTone,
  acceptConfirmation,
  cancelConfirmation,
  setActiveTab,
  loadStatus,
  loadEvents,
  loadConfig,
  loadOverrides,
  loadBlocklists,
  startUnbound,
  stopUnbound,
  reloadUnbound,
  saveConfig,
  syncDnsLists,
  addDnsList,
  toggleBlocklist,
  updateBlocklist,
  addOverride,
  removeOverride,
  allowDnsEvent,
  isBlocklistBusy,
  isOverrideBusy,
  isEventBusy,
  isEventDomainWhitelisted,
  goToEventPage,
  formatDnsNumber,
  timeAgo,
} = useDns()

function setUpstreamProfile(value: UiSelectValue) {
  upstreamProfile.value = value as DnsUpstreamProfile
}

function setEventPageSize(value: UiSelectValue) {
  eventPageSize.value = Number(value)
}
</script>

<template>
  <div
    id="page-dns"
    ref="pageRoot"
    class="page"
    data-native-view="dns"
  >
    <div class="tabs dns-section-tabs" role="tablist" aria-label="Seções de DNS">
      <button
        id="tab-btn-dns-overview"
        type="button"
        :class="['tab', 'dns-section-tab', { active: activeTab === 'overview' }]"
        role="tab"
        :aria-selected="activeTab === 'overview'"
        aria-controls="dns-tab-overview"
        @click="setActiveTab('overview')"
      >
        Visão Geral
      </button>
      <button
        id="tab-btn-dns-config"
        type="button"
        :class="['tab', 'dns-section-tab', { active: activeTab === 'config' }]"
        role="tab"
        :aria-selected="activeTab === 'config'"
        aria-controls="dns-tab-config"
        @click="setActiveTab('config')"
      >
        Configuração Global
      </button>
      <button
        id="tab-btn-dns-filters"
        type="button"
        :class="['tab', 'dns-section-tab', { active: activeTab === 'filters' }]"
        role="tab"
        :aria-selected="activeTab === 'filters'"
        aria-controls="dns-tab-filters"
        @click="setActiveTab('filters')"
      >
        Filtros &amp; Blocklists
      </button>
    </div>

    <div class="dns-actionbar">
      <div class="dns-service-summary">
        <span
          id="dns-status-dot"
          :class="['dns-live-dot', { active: serviceIsActive, failed: servicePresentation.className === 'dns-status-failed' }]"
        ></span>
        <div>
          <strong>Unbound DNS <span class="dns-version">v1.17+</span></strong>
          <span id="dns-service-note">{{ serviceNote }}</span>
        </div>
      </div>
      <div class="dns-action-buttons">
        <span v-if="serviceBadgeLabel" id="dns-status-badge" class="pill dns-status-badge" :class="servicePresentation.className">
          {{ serviceBadgeLabel }}
        </span>
        <button
          v-show="showStartButton"
          id="dns-btn-start"
          type="button"
          class="btn btn-success"
          :disabled="serviceBusy"
          @click="startUnbound"
        >
          {{ serviceAction === 'start' ? 'Iniciando…' : 'Iniciar Unbound' }}
        </button>
        <button
          v-show="showStopButton"
          id="dns-btn-stop"
          type="button"
          class="btn btn-danger"
          :disabled="serviceBusy"
          @click="stopUnbound"
        >
          {{ serviceAction === 'stop' ? 'Parando…' : 'Parar Unbound' }}
        </button>
        <button
          type="button"
          class="btn btn-ghost"
          :disabled="updateAllBusy || serviceBusy"
          @click="reloadUnbound"
        >
          {{ serviceAction === 'reload' ? 'Recarregando…' : 'Recarregar' }}
        </button>
      </div>
    </div>

    <div
      id="dns-tab-overview"
      v-show="activeTab === 'overview'"
      class="dns-tab-pane"
      role="tabpanel"
      aria-labelledby="tab-btn-dns-overview"
    >
      <div class="stats-strip dns-stats-strip">
        <div class="stat-cell">
          <div class="stat-label">Consultas (sessão)</div>
          <div id="dns-qpm" class="stat-val">{{ queriesLabel }}</div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Permitidas (sessão)</div>
          <div id="dns-allowed" class="stat-val">{{ allowedLabel }}</div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Bloqueadas RPZ (sessão)</div>
          <div id="dns-blocked" class="stat-val">{{ blockedLabel }}</div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Cache hit rate</div>
          <div id="dns-hit" class="stat-val">{{ hitRateLabel }}</div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Domínios nas listas</div>
          <div id="dns-policy-domains" class="stat-val">
            {{ policyDomainsLabel }}
          </div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Status</div>
          <div
            id="dns-status-val"
            :class="['stat-val', { ok: serviceIsActive }]"
          >
            {{ serviceStatusLabel }}
          </div>
        </div>
      </div>

      <div
        v-if="statsError"
        class="dns-telemetry-warning"
        role="alert"
      >
        Métricas do Unbound indisponíveis: {{ statsError }}
      </div>

      <div class="two-col dns-overview-grid">
        <div>
          <div class="dns-section-title">Informações do Unbound</div>
          <div class="card">
            <div class="card-body dns-info-list">
              <div class="dns-info-row">
                <span class="dns-info-label">Configuração</span>
                <span class="num dns-config-path">
                  /etc/unbound/unbound.conf.d/secentral.conf
                </span>
              </div>
              <div class="dns-info-row">
                <span class="dns-info-label">Queries totais</span>
                <span id="dns-total-queries" class="num dns-info-value">
                  {{ queriesLabel }}
                </span>
              </div>
              <div class="dns-info-row">
                <span class="dns-info-label">Permitidas</span>
                <span class="num dns-info-value">
                  {{ allowedLabel }}
                </span>
              </div>
              <div class="dns-info-row">
                <span class="dns-info-label">Bloqueadas por RPZ</span>
                <span class="num dns-info-value">
                  {{ blockedLabel }}
                </span>
              </div>
              <div class="dns-info-row">
                <span class="dns-info-label">Cache hits</span>
                <span id="dns-cache-hits" class="num dns-cache-hit-value">
                  {{ cacheHitsLabel }}
                </span>
              </div>
              <div class="dns-info-row">
                <span class="dns-info-label">Cache misses</span>
                <span id="dns-cache-misses" class="num dns-info-value">
                  {{ cacheMissesLabel }}
                </span>
              </div>
              <div class="dns-divider"></div>
              <div class="dns-info-note">
                ℹ O serviço Net-Daemon intercepta o DNS do host via
                systemd-resolved quando ativado.
              </div>
              <div class="dns-info-note">
                Os contadores dnstap são cumulativos desde o último início do
                Manager. O Dashboard persiste as diferenças em amostras e as
                distribui pelos intervalos do período selecionado.
              </div>
            </div>
          </div>
        </div>

        <div>
          <div class="dns-section-title">
            Eventos DNS recentes — dnstap
          </div>
          <div class="card">
            <div class="card-body card-body-0">
              <div class="dns-event-toolbar">
                <input
                  v-model="eventSearch"
                  type="search"
                  class="dns-event-search"
                  placeholder="Buscar domínio ou cliente..."
                  aria-label="Buscar nos eventos DNS"
                />
                <div
                  class="dns-event-filters"
                  aria-label="Filtrar decisões DNS"
                >
                  <button
                    v-for="filter in eventFilterOptions"
                    :key="filter.value"
                    type="button"
                    :class="[
                      'dns-event-filter',
                      { active: eventFilter === filter.value },
                    ]"
                    :aria-pressed="
                      eventFilter === filter.value ? 'true' : 'false'
                    "
                    @click="eventFilter = filter.value"
                  >
                    <span>{{ filter.label }}</span>
                    <strong class="num">
                      {{ eventCounts[filter.value].toLocaleString('pt-BR') }}
                    </strong>
                  </button>
                </div>
              </div>
              <div
                v-if="eventsError"
                class="dns-table-error"
                role="alert"
              >
                <span>{{ eventsError }}</span>
                <button
                  type="button"
                  class="btn btn-ghost dns-small-button"
                  :disabled="eventsLoading"
                  @click="loadEvents"
                >
                  Tentar novamente
                </button>
              </div>
              <div
                v-else-if="eventsReady && !eventsAvailable"
                class="dns-telemetry-warning"
              >
                Aguardando a conexão dnstap do Unbound.
              </div>
              <div class="dns-table-wrap">
                <table class="tbl dns-event-table">
                  <thead>
                    <tr>
                      <th>Horário</th>
                      <th>Cliente</th>
                      <th>Domínio</th>
                      <th>Decisão</th>
                      <th>Ações</th>
                    </tr>
                  </thead>
                  <tbody id="dns-recent-queries">
                    <tr
                      v-for="event in visibleDnsEvents"
                      :key="`${event.observedAt}-${event.clientIP}-${event.domain}`"
                    >
                      <td class="num dns-event-time">
                        {{ formatDnsEventTime(event.observedAt) }}
                      </td>
                      <td class="num dns-event-client">
                        {{ event.clientIP }}
                      </td>
                      <td class="dns-domain-cell">{{ event.domain }}</td>
                      <td>
                        <span
                          class="badge dns-event-decision"
                          :class="
                            event.blocked
                              ? 'dns-event-blocked'
                              : 'dns-event-allowed'
                          "
                        >
                          {{
                            event.blocked
                              ? 'BLOQUEADO · DNS'
                              : 'PERMITIDO'
                          }}
                        </span>
                      </td>
                      <td class="dns-event-actions">
                        <button
                          v-if="event.blocked"
                          type="button"
                          class="btn btn-ghost dns-event-action"
                          :disabled="
                            updateAllBusy ||
                            isEventBusy(event.domain) ||
                            isEventDomainWhitelisted(event.domain)
                          "
                          title="Adicionar à lista de permissões DNS e aplicar a política"
                          @click="allowDnsEvent(event)"
                        >
                          {{
                            isEventBusy(event.domain)
                              ? 'Aplicando…'
                              : isEventDomainWhitelisted(event.domain)
                                ? 'Permitido manualmente'
                                : 'Permitir domínio'
                          }}
                        </button>
                        <span v-else class="dns-event-no-action">—</span>
                      </td>
                    </tr>
                    <tr
                      v-if="
                        visibleDnsEvents.length === 0 &&
                        eventsReady &&
                        !eventsLoading &&
                        !eventsError
                      "
                    >
                      <td colspan="5" class="dns-empty-cell">
                        {{
                          dnsEvents.length
                            ? 'Nenhum evento corresponde aos filtros.'
                            : 'Nenhum evento DNS observado nesta sessão'
                        }}
                      </td>
                    </tr>
                    <tr
                      v-if="eventsLoading && dnsEvents.length === 0"
                    >
                      <td colspan="5" class="dns-empty-cell">
                        Carregando eventos…
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <div
                v-if="filteredDnsEvents.length > 0"
                class="dns-event-pagination"
              >
                <span class="dns-event-page-summary">
                  {{ eventPageSummary }}
                </span>
                <div class="dns-event-page-controls">
                  <UiSelect
                    id="dns-event-page-size"
                    class="dns-event-page-size"
                    :model-value="eventPageSize"
                    :options="eventPageSizeOptions"
                    aria-label="Quantidade de eventos DNS por página"
                    @update:model-value="setEventPageSize"
                  />
                  <button
                    type="button"
                    class="btn btn-ghost dns-event-page-button"
                    :disabled="eventCurrentPage <= 1"
                    aria-label="Primeira página de eventos DNS"
                    @click="goToEventPage(1)"
                  >
                    «
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost dns-event-page-button"
                    :disabled="eventCurrentPage <= 1"
                    aria-label="Página anterior de eventos DNS"
                    @click="goToEventPage(eventCurrentPage - 1)"
                  >
                    ‹
                  </button>
                  <span class="num dns-event-page-number">
                    {{ eventCurrentPage }} / {{ eventTotalPages }}
                  </span>
                  <button
                    type="button"
                    class="btn btn-ghost dns-event-page-button"
                    :disabled="eventCurrentPage >= eventTotalPages"
                    aria-label="Próxima página de eventos DNS"
                    @click="goToEventPage(eventCurrentPage + 1)"
                  >
                    ›
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost dns-event-page-button"
                    :disabled="eventCurrentPage >= eventTotalPages"
                    aria-label="Última página de eventos DNS"
                    @click="goToEventPage(eventTotalPages)"
                  >
                    »
                  </button>
                </div>
              </div>
              <div class="dns-cache-note">
                Bloqueios RPZ usam NXDOMAIN com RA desmarcado; um NXDOMAIN
                legítimo do upstream continua sendo mostrado como permitido.
                O horário vem diretamente do evento dnstap.
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div
      id="dns-tab-config"
      v-show="activeTab === 'config'"
      class="dns-tab-pane"
      role="tabpanel"
      aria-labelledby="tab-btn-dns-config"
    >
      <div class="two-col dns-config-grid">
        <!-- Coluna da Esquerda: Resolução & Domínios -->
        <div class="dns-config-col">
          <!-- Card 1: Upstream WAN -->
          <div class="card dns-config-card">
            <div class="card-header">
              <span class="card-title">
                Provedores DNS Upstream (Encaminhamento WAN com DoT)
              </span>
            </div>
            <div class="card-body">
              <div class="form-group dns-config-group">
                <label class="form-label" for="dns-upstream-profile">
                  Perfil de Provedor Upstream
                </label>
                <UiSelect
                  id="dns-upstream-profile"
                  :model-value="upstreamProfile"
                  :options="upstreamProfileOptions"
                  class="dns-config-control"
                  aria-label="Perfil de Upstream"
                  :disabled="configLoading || configSaving || serviceBusy"
                  @update:model-value="setUpstreamProfile"
                />
              </div>

              <div
                id="dns-upstream-custom-wrap"
                v-show="upstreamProfile === 'custom'"
                class="form-group dns-config-group"
              >
                <label class="form-label" for="dns-upstream-custom">
                  Endereços DNS / DoT Customizados
                </label>
                <textarea
                  id="dns-upstream-custom"
                  v-model="upstreamCustom"
                  class="dns-config-control dns-custom-upstream"
                  placeholder="Ex: 9.9.9.9@853#dns.quad9.net&#10;1.1.1.1@853#cloudflare-dns.com"
                  rows="3"
                  :disabled="configLoading || configSaving || serviceBusy"
                ></textarea>
                <div class="dns-field-hint">
                  Formato: <code>IP@PORTA#HOSTNAME</code> (DoT) ou <code>IP</code> (DNS tradicional).
                </div>
              </div>
            </div>
          </div>

          <!-- Card 2: Domínio Interno da Rede Corporativa -->
          <div class="card dns-config-card">
            <div class="card-header">
              <span class="card-title">
                Domínio Local & Rede Corporativa (Active Directory / Zonas Internas)
              </span>
            </div>
            <div class="card-body">
              <div class="form-group dns-config-group">
                <label class="form-label" for="dns-local-domain">
                  Domínio da Rede Interna (LAN)
                </label>
                <input
                  id="dns-local-domain"
                  v-model="localDomain"
                  type="text"
                  class="form-control dns-config-control"
                  placeholder="Ex: empresa.local, corp.lan"
                  :disabled="configLoading || configSaving || serviceBusy"
                />
                <div class="dns-field-hint">
                  Configura <code>private-domain</code> e <code>domain-insecure</code> no Unbound, permitindo resolução de nomes locais sem bloqueio do DNSSEC.
                </div>
              </div>

              <div class="form-group dns-config-group">
                <label class="form-label" for="dns-domain-forward">
                  Encaminhamento de Zonas Internas (Forward Específico)
                </label>
                <textarea
                  id="dns-domain-forward"
                  v-model="domainForward"
                  class="dns-config-control dns-custom-upstream"
                  placeholder="Ex: empresa.local 10.0.0.53&#10;ad.empresa.com.br 10.0.0.10, 10.0.0.11"
                  rows="3"
                  :disabled="configLoading || configSaving || serviceBusy"
                ></textarea>
                <div class="dns-field-hint">
                  Encaminha consultas de subdomínios internos para servidores DNS/AD específicos da empresa. Formato: <code>dominio IP_DO_DNS_INTERNO</code>.
                </div>
              </div>
            </div>
          </div>

          <!-- Card 3: Privacidade & Proteção -->
          <div class="card dns-config-card">
            <div class="card-header">
              <span class="card-title">
                Privacidade e Proteção de Metadados
              </span>
            </div>
            <div class="card-body">
              <div class="dns-settings-grid">
                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      QNAME Minimisation (RFC 7816)
                    </div>
                    <div class="dns-setting-desc">
                      Envia apenas fragmentos mínimos da consulta para servidores raiz/TLD, ocultando subdomínios em consultas recursivas.
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="qnameProtections"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="QNAME Minimisation"
                      @toggle="qnameProtections = $event"
                    />
                  </div>
                </div>

                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      Ocultar Identidade do Servidor
                    </div>
                    <div class="dns-setting-desc">
                      Omite versão e nome do Unbound em sondagens diagnósticas de fingerprinting.
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="hideIdentity"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="Ocultar Identidade do Servidor"
                      @toggle="hideIdentity = $event"
                    />
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Coluna da Direita: Segurança, Criptografia, Performance & Cache -->
        <div class="dns-config-col">
          <!-- Card 4: Segurança & DoT LAN -->
          <div class="card dns-config-card">
            <div class="card-header">
              <span class="card-title">
                Segurança, Criptografia e Bloqueio de Evasão
              </span>
            </div>
            <div class="card-body">
              <div class="dns-settings-grid">
                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      DNS-over-TLS (DoT) Local na LAN
                    </div>
                    <div class="dns-setting-desc">
                      No modo Gateway, ao ativar, o SECENTRAL abre somente TCP 853 na interface LAN enquanto o Unbound estiver ativo; ao desativar ou parar o serviço, a permissão é removida. Clientes Android, iOS, Linux e Windows podem usar DNS Privado com criptografia e auditoria.
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="dotLanEnabled"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="DNS-over-TLS Local na LAN"
                      @toggle="dotLanEnabled = $event"
                    />
                  </div>
                </div>

                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      Validação DNSSEC Estrita
                    </div>
                    <div class="dns-setting-desc">
                      Valida assinaturas criptográficas de zonas com trust-anchor oficial da IANA (<code>root.key</code>), prevenindo spoofing e envenenamento de cache.
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="dnssecEnabled"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="Validação DNSSEC"
                      @toggle="dnssecEnabled = $event"
                    />
                  </div>
                </div>

                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      Bloqueio de Evasão DNS (Anti-Bypass)
                    </div>
                    <div class="dns-setting-desc">
                      No modo Gateway, redireciona DNS clássico TCP/UDP 53 da LAN para o Unbound e bloqueia somente o DoT/DoQ encaminhado a servidores externos na porta 853. O DoT local liberado acima e o DoT upstream do próprio Unbound não são bloqueados. DNS sobre HTTPS usa a porta 443 e exige inteligência de destino adicional.
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="blockDnsBypass"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="Bloqueio de Evasão DNS"
                      @toggle="blockDnsBypass = $event"
                    />
                  </div>
                </div>
              </div>
            </div>
          </div>

          <!-- Card 5: Performance, Cache e Resiliência -->
          <div class="card dns-config-card">
            <div class="card-header">
              <span class="card-title">
                Performance, Cache e Resiliência
              </span>
            </div>
            <div class="card-body">
              <div class="dns-settings-grid">
                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      Cache Prefetch
                    </div>
                    <div class="dns-setting-desc">
                      Renovação antecipada em background para domínios populares antes de expirar o TTL (latência zero).
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="prefetchEnabled"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="Cache Prefetch"
                      @toggle="prefetchEnabled = $event"
                    />
                  </div>
                </div>

                <div class="dns-setting-item">
                  <div class="dns-setting-info">
                    <div class="dns-setting-title">
                      Serve Expired (Alta Disponibilidade)
                    </div>
                    <div class="dns-setting-desc">
                      Responde com cache expirado quando servidores externos caírem (RFC 8767).
                    </div>
                  </div>
                  <div class="dns-setting-toggle">
                    <UiSwitch
                      :checked="serveExpired"
                      :disabled="configLoading || configSaving || serviceBusy"
                      aria-label="Serve Expired"
                      @toggle="serveExpired = $event"
                    />
                  </div>
                </div>
              </div>

              <div class="dns-ttl-row">
                <div class="form-group dns-config-group">
                  <label class="form-label" for="dns-cache-min-ttl">
                    TTL Mínimo (segundos)
                  </label>
                  <input
                    id="dns-cache-min-ttl"
                    v-model.number="cacheMinTTL"
                    type="number"
                    min="0"
                    max="86400"
                    class="form-control dns-config-control"
                    :disabled="configLoading || configSaving || serviceBusy"
                  />
                  <div class="dns-field-hint">Mínimo (padrão: 60s).</div>
                </div>

                <div class="form-group dns-config-group">
                  <label class="form-label" for="dns-cache-max-ttl">
                    TTL Máximo (segundos)
                  </label>
                  <input
                    id="dns-cache-max-ttl"
                    v-model.number="cacheMaxTTL"
                    type="number"
                    min="60"
                    max="604800"
                    class="form-control dns-config-control"
                    :disabled="configLoading || configSaving || serviceBusy"
                  />
                  <div class="dns-field-hint">Máximo (padrão: 86400s / 24h).</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Barra de Ação Global -->
      <div class="card dns-config-action-card">
        <div class="card-body dns-config-action-body">
          <div v-if="configError" class="dns-form-error" role="alert">
            <span>{{ configError }}</span>
            <button
              type="button"
              class="btn btn-ghost dns-small-button"
              :disabled="configLoading"
              @click="loadConfig"
            >
              Recarregar
            </button>
          </div>
          <div class="dns-config-submit-wrap">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="configLoading || configSaving || serviceBusy"
              @click="saveConfig"
            >
              {{ configSaving ? 'Salvando e Aplicando no Unbound…' : 'Salvar e Aplicar Configurações do Unbound' }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <div
      id="dns-tab-filters"
      v-show="activeTab === 'filters'"
      class="dns-tab-pane"
      role="tabpanel"
      aria-labelledby="tab-btn-dns-filters"
    >
      <div class="two-col dns-filter-grid">
        <div class="card">
          <div class="card-header dns-filter-header">
            <span class="card-title">Listas de Bloqueio (RPZ)</span>
            <button
              type="button"
              class="btn btn-ghost dns-small-button"
              :disabled="updateAllBusy || addListBusy"
              @click="syncDnsLists"
            >
              {{ syncBusy ? 'Sincronizando…' : '↺ Sincronizar Agora' }}
            </button>
          </div>
          <div class="card-body">
            <p class="dns-filter-description">
              Adicione listas Unbound, RPZ, HOSTS, domínios, wildcard, ABP/AdGuard ou regex.
              O formato pode ser detectado automaticamente; regras sem equivalente DNS são
              ignoradas com segurança e nenhuma conversão pode ampliar silenciosamente o escopo.
            </p>

            <form
              class="toolbar dns-list-toolbar"
              @submit.prevent="addDnsList"
            >
              <input
                id="dns-new-list-name"
                ref="newListNameInput"
                v-model="newListName"
                type="text"
                class="toolbar-search dns-list-name"
                placeholder="Nome da lista"
                aria-label="Nome da lista personalizada"
                maxlength="80"
                :disabled="addListBusy || updateAllBusy"
              />
              <input
                id="dns-new-list-url"
                ref="newListInput"
                v-model="newListURL"
                type="text"
                inputmode="url"
                autocomplete="url"
                spellcheck="false"
                class="toolbar-search dns-list-url"
                placeholder="https://raw.githubusercontent.com/.../hosts"
                aria-label="Endereço HTTPS da lista personalizada"
                :disabled="addListBusy || updateAllBusy"
              />
              <UiSelect
                id="dns-new-list-format"
                v-model="newListFormat"
                class="dns-list-format"
                :options="blocklistFormatOptions"
                aria-label="Formato da lista personalizada"
                :disabled="addListBusy || updateAllBusy"
              />
              <button
                type="submit"
                class="btn btn-primary"
                :disabled="addListBusy || updateAllBusy"
              >
                {{ addListBusy ? 'Adicionando…' : '+ Adicionar Lista' }}
              </button>
            </form>

            <div id="dns-bl-list">
              <div
                v-if="blocklistUpdateError"
                class="dns-inline-error dns-update-error"
                role="alert"
              >
                <span>
                  {{ blocklistUpdateError }}
                  A política anterior foi preservada.
                </span>
                <button
                  type="button"
                  class="btn btn-ghost dns-small-button"
                  :disabled="updateAllBusy"
                  @click="syncDnsLists"
                >
                  Tentar novamente
                </button>
              </div>
              <div
                v-if="blocklistsError"
                class="dns-inline-error"
                role="alert"
              >
                <span>{{ blocklistsError }}</span>
                <button
                  type="button"
                  class="btn btn-ghost dns-small-button"
                  :disabled="blocklistsLoading"
                  @click="loadBlocklists"
                >
                  Tentar novamente
                </button>
              </div>
              <div
                v-else-if="blocklistsLoading && blocklists.length === 0"
                class="dns-list-state"
              >
                Carregando…
              </div>
              <div
                v-else-if="blocklistsReady && blocklists.length === 0"
                class="dns-list-state dns-list-state-padded"
              >
                Nenhuma blocklist DNS configurada.
              </div>
              <div
                v-for="blocklist in blocklists"
                :key="blocklist.id"
                class="bl-card"
              >
                <div class="dns-blocklist-copy">
                  <div class="bl-name">{{ blocklist.name }}</div>
                  <div class="bl-sub">
                    <span class="num">
                      {{ formatDnsNumber(blocklist.entryCount) }}
                    </span>
                    domínios<span v-if="blocklist.lastFetched">
                      · {{ timeAgo(blocklist.lastFetched) }}</span
                    >
                  </div>
                </div>
                <div class="bl-right">
                  <UiSwitch
                    :checked="blocklist.enabled"
                    :disabled="
                      isBlocklistBusy(blocklist.id) || updateAllBusy
                    "
                    :aria-label="
                      `${
                        blocklist.enabled ? 'Desabilitar' : 'Habilitar'
                      } ${blocklist.name}`
                    "
                    @toggle="toggleBlocklist(blocklist)"
                  />
                  <button
                    type="button"
                    class="btn btn-ghost dns-small-button"
                    :disabled="
                      isBlocklistBusy(blocklist.id) ||
                      updateAllBusy ||
                      !blocklist.enabled
                    "
                    @click="updateBlocklist(blocklist)"
                  >
                    {{
                      isBlocklistBusy(blocklist.id)
                        ? 'Atualizando…'
                        : 'Atualizar'
                    }}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div>
          <div class="card dns-override-card">
            <div class="card-header">
              <span class="card-title">Whitelist Manual</span>
            </div>
            <div class="card-body">
              <p class="dns-override-description">
                Domínios que NUNCA serão bloqueados, ignorando as blocklists
                acima.
              </p>
              <form
                class="toolbar dns-override-toolbar"
                @submit.prevent="addOverride('white')"
              >
                <input
                  id="dns-whitelist-input"
                  ref="whitelistField"
                  v-model="whitelistInput"
                  type="text"
                  class="toolbar-search"
                  placeholder="ex: google.com"
                  :disabled="overrideAddBusy !== null"
                />
                <button
                  type="submit"
                  class="btn dns-add-override"
                  :disabled="overrideAddBusy !== null"
                  aria-label="Adicionar à whitelist"
                >
                  {{ overrideAddBusy === 'white' ? '…' : '+' }}
                </button>
              </form>
              <div id="dns-whitelist-items" class="dns-override-items">
                <div
                  v-for="override in whitelistOverrides"
                  :key="override.id"
                  class="dns-override-item"
                >
                  <span>{{ override.domain }}</span>
                  <button
                    type="button"
                    class="btn btn-ghost dns-remove-override"
                    :disabled="isOverrideBusy(override.id)"
                    :aria-label="`Remover ${override.domain} da whitelist`"
                    @click="removeOverride(override)"
                  >
                    ✕
                  </button>
                </div>
                <div
                  v-if="
                    whitelistOverrides.length === 0 &&
                    overridesReady &&
                    !overridesLoading
                  "
                  class="dns-override-empty"
                >
                  Nenhum domínio adicionado.
                </div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <span class="card-title">Blacklist Manual</span>
            </div>
            <div class="card-body">
              <p class="dns-override-description">
                Domínios que SEMPRE serão bloqueados.
              </p>
              <form
                class="toolbar dns-override-toolbar"
                @submit.prevent="addOverride('black')"
              >
                <input
                  id="dns-blacklist-input"
                  ref="blacklistField"
                  v-model="blacklistInput"
                  type="text"
                  class="toolbar-search"
                  placeholder="ex: facebook.com"
                  :disabled="overrideAddBusy !== null"
                />
                <button
                  type="submit"
                  class="btn dns-add-override"
                  :disabled="overrideAddBusy !== null"
                  aria-label="Adicionar à blacklist"
                >
                  {{ overrideAddBusy === 'black' ? '…' : '+' }}
                </button>
              </form>
              <div id="dns-blacklist-items" class="dns-override-items">
                <div
                  v-for="override in blacklistOverrides"
                  :key="override.id"
                  class="dns-override-item"
                >
                  <span>{{ override.domain }}</span>
                  <button
                    type="button"
                    class="btn btn-ghost dns-remove-override"
                    :disabled="isOverrideBusy(override.id)"
                    :aria-label="`Remover ${override.domain} da blacklist`"
                    @click="removeOverride(override)"
                  >
                    ✕
                  </button>
                </div>
                <div
                  v-if="
                    blacklistOverrides.length === 0 &&
                    overridesReady &&
                    !overridesLoading
                  "
                  class="dns-override-empty"
                >
                  Nenhum domínio adicionado.
                </div>
              </div>
              <div
                v-if="overridesLoading && !overridesReady"
                class="dns-override-empty"
              >
                Carregando…
              </div>
              <div
                v-if="overridesError"
                class="dns-inline-error dns-overrides-error"
                role="alert"
              >
                <span>{{ overridesError }}</span>
                <button
                  type="button"
                  class="btn btn-ghost dns-small-button"
                  :disabled="overridesLoading"
                  @click="loadOverrides"
                >
                  Tentar novamente
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div
      :class="['toast', 'dns-toast', toastType, { show: toastVisible }]"
      role="status"
      aria-live="polite"
    >
      {{ toastMessage }}
    </div>

    <UiConfirmDialog
      id="dns-confirm-dialog"
      :open="confirmOpen"
      :title="confirmTitle"
      :message="confirmMessage"
      :confirm-label="confirmLabel"
      :cancel-label="cancelLabel"
      :tone="confirmTone"
      @confirm="acceptConfirmation"
      @cancel="cancelConfirmation"
    />
  </div>
</template>

<style scoped src="./dns.css"></style>
