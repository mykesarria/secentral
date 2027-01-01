import {
  computed,
  nextTick,
  onBeforeUnmount,
  onMounted,
  ref,
  watch,
} from 'vue'

import {
  createDnsBlocklist,
  createDnsOverride,
  deleteDnsOverride,
  fetchDnsBlocklists,
  fetchDnsEvents,
  fetchDnsGlobalConfig,
  fetchDnsOverrides,
  fetchDnsStats,
  fetchDnsStatus,
  fetchDnsUpstream,
  saveDnsGlobalConfig,
  saveDnsUpstream,
  startDnsService,
  stopDnsService,
  toggleDnsBlocklist,
  updateAllBlocklists,
  updateDnsBlocklist,
} from './dns.api'
import { useConfirmDialog } from '@/shared/ui/useConfirmDialog'
import {
  formatDnsNumber,
  formatDnsEventTime,
  statusPresentation,
  timeAgo,
} from './dns.utils'
import type {
  DnsBlocklist,
  DnsBlocklistFormat,
  DnsEvent,
  DnsEventFilter,
  DnsOverride,
  DnsOverrideType,
  DnsStats,
  DnsTab,
  DnsUpstreamProfile,
  ServiceAction,
  ToastType,
} from './types'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

const emptyStats = (): DnsStats => ({
  available: false,
  queriesTotal: 0,
  cacheHits: 0,
  cacheMisses: 0,
  hitRatePct: 0,
  queriesBlocked: 0,
  queriesAllowed: 0,
  policyDomains: 0,
})

export function useDns() {
  const pageRoot = ref<HTMLElement | null>(null)
  const newListNameInput = ref<HTMLInputElement | null>(null)
  const newListInput = ref<HTMLInputElement | null>(null)
  const whitelistField = ref<HTMLInputElement | null>(null)
  const blacklistField = ref<HTMLInputElement | null>(null)
  const pageActive = ref(false)
  const activeTab = ref<DnsTab>('overview')

  const serviceStatus = ref('unknown')
  const statusReady = ref(false)
  const statusError = ref('')
  const serviceAction = ref<ServiceAction | null>(null)
  const stats = ref<DnsStats>(emptyStats())
  const statsReady = ref(false)
  const statsError = ref('')
  const dnsEvents = ref<DnsEvent[]>([])
  const eventsAvailable = ref(false)
  const eventsLoading = ref(false)
  const eventsReady = ref(false)
  const eventsError = ref('')
  const eventFilter = ref<DnsEventFilter>('all')
  const eventSearch = ref('')
  const eventPageSize = ref(10)
  const eventCurrentPage = ref(1)
  const eventBusyDomains = ref(new Set<string>())

  const upstreamProfile = ref<DnsUpstreamProfile>('quad9-cf')
  const upstreamCustom = ref('')
  const localDomain = ref('')
  const domainForward = ref('')
  const dnssecEnabled = ref(true)
  const dotLanEnabled = ref(false)
  const blockDnsBypass = ref(false)
  const qnameProtections = ref(true)
  const prefetchEnabled = ref(true)
  const serveExpired = ref(false)
  const cacheMinTTL = ref(60)
  const cacheMaxTTL = ref(86400)
  const hideIdentity = ref(true)

  const configLoading = ref(false)
  const configSaving = ref(false)
  const configError = ref('')

  const blocklists = ref<DnsBlocklist[]>([])
  const blocklistsLoading = ref(false)
  const blocklistsReady = ref(false)
  const blocklistsError = ref('')
  const blocklistUpdateError = ref('')
  const blocklistUpdateWarning = ref('')
  const newListName = ref('')
  const newListURL = ref('')
  const newListFormat = ref<DnsBlocklistFormat>('auto')
  const addListBusy = ref(false)
  const syncBusy = ref(false)
  const blocklistBusyIDs = ref(new Set<string>())

  const overrides = ref<DnsOverride[]>([])
  const overridesLoading = ref(false)
  const overridesReady = ref(false)
  const overridesError = ref('')
  const whitelistInput = ref('')
  const blacklistInput = ref('')
  const overrideAddBusy = ref<DnsOverrideType | null>(null)
  const overrideBusyIDs = ref(new Set<string>())

  const toastVisible = ref(false)
  const toastMessage = ref('')
  const toastType = ref<ToastType>('ok')
  const {
    confirmOpen,
    confirmTitle,
    confirmMessage,
    confirmLabel,
    cancelLabel,
    confirmTone,
    requestConfirmation,
    acceptConfirmation,
    cancelConfirmation,
  } = useConfirmDialog()

  let activeObserver: MutationObserver | undefined
  let refreshTimer: number | undefined
  let serviceRefreshTimer: number | undefined
  let toastTimer: number | undefined
  let refreshInFlight = false

  const servicePresentation = computed(() =>
    statusPresentation(serviceStatus.value),
  )
  const serviceBadgeLabel = computed(() =>
    statusReady.value ? servicePresentation.value.label : 'verificando…',
  )
  const serviceNote = computed(() =>
    statusReady.value
      ? servicePresentation.value.note
      : 'Verificando status do serviço…',
  )
  const serviceStatusLabel = computed(() =>
    statusReady.value ? servicePresentation.value.label : '—',
  )
  const serviceIsActive = computed(
    () => statusReady.value && serviceStatus.value === 'active',
  )
  const showStartButton = computed(
    () => statusReady.value && serviceStatus.value !== 'active',
  )
  const showStopButton = computed(
    () => statusReady.value && serviceStatus.value === 'active',
  )
  const serviceBusy = computed(
    () => serviceAction.value !== null || syncBusy.value,
  )
  const anyBlocklistBusy = computed(
    () => blocklistBusyIDs.value.size > 0,
  )
  const eventPolicyBusy = computed(
    () => eventBusyDomains.value.size > 0,
  )
  const updateAllBusy = computed(
    () =>
      syncBusy.value ||
      serviceAction.value !== null ||
      anyBlocklistBusy.value ||
      eventPolicyBusy.value,
  )

  const hasLiveStats = computed(
    () => statsReady.value && stats.value.available,
  )
  const queriesLabel = computed(() =>
    hasLiveStats.value ? formatDnsNumber(stats.value.queriesTotal) : '—',
  )
  const hitRateLabel = computed(() =>
    hasLiveStats.value ? `${stats.value.hitRatePct.toFixed(1)}%` : '—',
  )
  const blockedLabel = computed(() =>
    hasLiveStats.value ? formatDnsNumber(stats.value.queriesBlocked) : '—',
  )
  const allowedLabel = computed(() =>
    hasLiveStats.value ? formatDnsNumber(stats.value.queriesAllowed) : '—',
  )
  const policyDomainsLabel = computed(() =>
    statsReady.value ? formatDnsNumber(stats.value.policyDomains) : '—',
  )
  const cacheHitsLabel = computed(() =>
    hasLiveStats.value ? formatDnsNumber(stats.value.cacheHits) : '—',
  )
  const cacheMissesLabel = computed(() =>
    hasLiveStats.value ? formatDnsNumber(stats.value.cacheMisses) : '—',
  )

  const whitelistOverrides = computed(() =>
    overrides.value.filter((override) => override.type === 'white'),
  )
  const blacklistOverrides = computed(() =>
    overrides.value.filter((override) => override.type === 'black'),
  )
  const eventCounts = computed(() => ({
    all: dnsEvents.value.length,
    blocked: dnsEvents.value.filter((event) => event.blocked).length,
    allowed: dnsEvents.value.filter((event) => !event.blocked).length,
  }))
  const filteredDnsEvents = computed(() => {
    const search = eventSearch.value.trim().toLowerCase()
    return dnsEvents.value.filter((event) => {
      if (eventFilter.value === 'blocked' && !event.blocked) return false
      if (eventFilter.value === 'allowed' && event.blocked) return false
      if (!search) return true
      return `${event.domain} ${event.clientIP} ${event.transport}`
        .toLowerCase()
        .includes(search)
    })
  })
  const eventTotalPages = computed(() =>
    Math.max(
      1,
      Math.ceil(filteredDnsEvents.value.length / eventPageSize.value),
    ),
  )
  const visibleDnsEvents = computed(() => {
    const offset = (eventCurrentPage.value - 1) * eventPageSize.value
    return filteredDnsEvents.value.slice(
      offset,
      offset + eventPageSize.value,
    )
  })
  const eventPageSummary = computed(() => {
    const total = filteredDnsEvents.value.length
    if (!total) return 'Nenhum evento'
    const first = (eventCurrentPage.value - 1) * eventPageSize.value + 1
    const last = Math.min(first + eventPageSize.value - 1, total)
    return `Mostrando ${first.toLocaleString('pt-BR')}–${last.toLocaleString('pt-BR')} de ${total.toLocaleString('pt-BR')}`
  })

  function showToast(message: string, type: ToastType = 'ok') {
    toastMessage.value = message
    toastType.value = type
    toastVisible.value = true
    if (toastTimer) window.clearTimeout(toastTimer)
    toastTimer = window.setTimeout(() => {
      toastVisible.value = false
    }, 3200)
  }

  function setBlocklistBusy(id: string, busy: boolean) {
    const next = new Set(blocklistBusyIDs.value)
    if (busy) next.add(id)
    else next.delete(id)
    blocklistBusyIDs.value = next
  }

  function isBlocklistBusy(id: string): boolean {
    return blocklistBusyIDs.value.has(id)
  }

  function setOverrideBusy(id: string, busy: boolean) {
    const next = new Set(overrideBusyIDs.value)
    if (busy) next.add(id)
    else next.delete(id)
    overrideBusyIDs.value = next
  }

  function isOverrideBusy(id: string): boolean {
    return overrideBusyIDs.value.has(id)
  }

  function normalizedDomain(domain: string): string {
    return domain.trim().toLowerCase().replace(/\.$/, '')
  }

  function setEventBusy(domain: string, busy: boolean) {
    const key = normalizedDomain(domain)
    const next = new Set(eventBusyDomains.value)
    if (busy) next.add(key)
    else next.delete(key)
    eventBusyDomains.value = next
  }

  function isEventBusy(domain: string): boolean {
    return eventBusyDomains.value.has(normalizedDomain(domain))
  }

  function isEventDomainWhitelisted(domain: string): boolean {
    const key = normalizedDomain(domain)
    return whitelistOverrides.value.some(
      (override) => normalizedDomain(override.domain) === key,
    )
  }

  function goToEventPage(page: number) {
    eventCurrentPage.value = Math.min(
      Math.max(1, Math.round(page)),
      eventTotalPages.value,
    )
  }

  function setActiveTab(tab: DnsTab) {
    activeTab.value = tab
  }

  async function loadStatus() {
    try {
      serviceStatus.value = await fetchDnsStatus()
      statusError.value = ''
    } catch (error) {
      serviceStatus.value = 'unknown'
      statusError.value = errorMessage(error)
    } finally {
      statusReady.value = true
    }
  }

  async function loadStats() {
    try {
      stats.value = await fetchDnsStats()
      statsError.value = ''
      statsReady.value = true
    } catch (error) {
      // Never retain prior counters after a failed refresh: their values look
      // current but their collection time is unknown.
      stats.value = emptyStats()
      statsError.value = errorMessage(error)
      statsReady.value = true
    }
  }

  async function loadEvents() {
    eventsLoading.value = true
    try {
      const snapshot = await fetchDnsEvents()
      dnsEvents.value = snapshot.events
      eventsAvailable.value = snapshot.available
      eventsError.value = ''
      eventsReady.value = true
    } catch (error) {
      // DNS events are operational evidence; retaining a previous response
      // after a collection failure would misrepresent it as current.
      dnsEvents.value = []
      eventsAvailable.value = false
      eventsError.value = errorMessage(error)
      eventsReady.value = true
    } finally {
      eventsLoading.value = false
    }
  }

  async function loadConfig() {
    configLoading.value = true
    try {
      const config = await fetchDnsGlobalConfig()
      upstreamProfile.value = config.dns_upstream_profile
      upstreamCustom.value = config.dns_upstream_custom
      localDomain.value = config.local_domain
      domainForward.value = config.domain_forward
      dnssecEnabled.value = config.dnssec_enabled
      dotLanEnabled.value = config.dot_lan_enabled
      blockDnsBypass.value = config.block_dns_bypass
      qnameProtections.value = config.qname_protections
      prefetchEnabled.value = config.prefetch_enabled
      serveExpired.value = config.serve_expired
      cacheMinTTL.value = config.cache_min_ttl
      cacheMaxTTL.value = config.cache_max_ttl
      hideIdentity.value = config.hide_identity
      configError.value = ''
    } catch (error) {
      configError.value = errorMessage(error)
    } finally {
      configLoading.value = false
    }
  }

  async function loadOverrides() {
    overridesLoading.value = true
    try {
      overrides.value = await fetchDnsOverrides()
      overridesError.value = ''
      overridesReady.value = true
    } catch (error) {
      overridesError.value = errorMessage(error)
      overridesReady.value = true
    } finally {
      overridesLoading.value = false
    }
  }

  async function loadBlocklists() {
    blocklistsLoading.value = true
    try {
      blocklists.value = await fetchDnsBlocklists()
      blocklistsError.value = ''
      blocklistsReady.value = true
    } catch (error) {
      blocklistsError.value = errorMessage(error)
      blocklistsReady.value = true
    } finally {
      blocklistsLoading.value = false
    }
  }

  async function refreshOverview() {
    if (refreshInFlight || !pageActive.value) return
    refreshInFlight = true
    try {
      await loadStatus()
      if (serviceIsActive.value) {
        await Promise.allSettled([loadStats(), loadEvents()])
      } else {
        stats.value = emptyStats()
        statsReady.value = true
        statsError.value = ''
        dnsEvents.value = []
        eventsAvailable.value = false
        eventsError.value = ''
        eventsReady.value = true
      }
    } finally {
      refreshInFlight = false
    }
  }

  function stopRefreshTimer() {
    if (refreshTimer) {
      window.clearInterval(refreshTimer)
      refreshTimer = undefined
    }
  }

  function startRefreshTimer() {
    stopRefreshTimer()
    refreshTimer = window.setInterval(() => {
      void refreshOverview()
    }, 15_000)
  }

  function scheduleServiceRefresh(delay: number) {
    if (serviceRefreshTimer) window.clearTimeout(serviceRefreshTimer)
    serviceRefreshTimer = window.setTimeout(() => {
      if (pageActive.value) void refreshOverview()
    }, delay)
  }

  async function loadPage() {
    void refreshOverview()
    await Promise.allSettled([
      loadConfig(),
      loadOverrides(),
      loadBlocklists(),
    ])
  }

  async function startUnbound() {
    if (serviceBusy.value) return
    serviceAction.value = 'start'
    try {
      await startDnsService()
      showToast('Unbound iniciado com sucesso!', 'ok')
      await Promise.allSettled([loadStatus(), loadStats()])
      scheduleServiceRefresh(1500)
    } catch (error) {
      showToast(`Erro ao iniciar Unbound: ${errorMessage(error)}`, 'warn')
    } finally {
      serviceAction.value = null
    }
  }

  async function stopUnbound() {
    if (serviceBusy.value) return
    const accepted = await requestConfirmation({
      title: 'Parar o serviço DNS?',
      message:
        'Parar o Unbound desabilitará a resolução DNS local. Se alguma rede DHCP ainda anunciar o gateway como DNS, altere primeiro os servidores DNS IPv4 na tela Rede; a operação será recusada para não deixar clientes sem resolução.',
      confirmLabel: 'Parar Unbound',
      tone: 'warning',
    })
    if (!accepted) return

    serviceAction.value = 'stop'
    try {
      await stopDnsService()
      showToast('Unbound parado.', 'ok')
      await loadStatus()
      scheduleServiceRefresh(1000)
    } catch (error) {
      showToast(`Erro ao parar Unbound: ${errorMessage(error)}`, 'warn')
    } finally {
      serviceAction.value = null
    }
  }

  async function reloadUnbound() {
    if (updateAllBusy.value) return
    serviceAction.value = 'reload'
    try {
      await updateAllBlocklists()
      showToast('Configuração Unbound recarregada.', 'ok')
      await Promise.allSettled([loadBlocklists(), loadStats(), loadStatus()])
    } catch (error) {
      showToast(`Erro ao recarregar Unbound: ${errorMessage(error)}`, 'warn')
    } finally {
      serviceAction.value = null
    }
  }

  async function saveConfig() {
    if (configSaving.value || serviceBusy.value) return
    configSaving.value = true
    configError.value = ''
    showToast('Salvando e aplicando configurações do Unbound...', 'info')
    try {
      await saveDnsGlobalConfig({
        dns_upstream_profile: upstreamProfile.value,
        dns_upstream_custom: upstreamCustom.value,
        local_domain: localDomain.value,
        domain_forward: domainForward.value,
        dnssec_enabled: dnssecEnabled.value,
        dot_lan_enabled: dotLanEnabled.value,
        block_dns_bypass: blockDnsBypass.value,
        qname_protections: qnameProtections.value,
        prefetch_enabled: prefetchEnabled.value,
        serve_expired: serveExpired.value,
        cache_min_ttl: Number(cacheMinTTL.value) || 60,
        cache_max_ttl: Number(cacheMaxTTL.value) || 86400,
        hide_identity: hideIdentity.value,
      })
      showToast('Configurações do Unbound salvas e aplicadas com sucesso!', 'ok')
    } catch (error) {
      configError.value = errorMessage(error)
      showToast(`Erro ao salvar configuração: ${configError.value}`, 'warn')
    } finally {
      configSaving.value = false
    }
  }

  async function syncDnsLists() {
    if (updateAllBusy.value) return
    syncBusy.value = true
    blocklistUpdateError.value = ''
    blocklistUpdateWarning.value = ''
    showToast('Atualizando todas as blocklists DNS…', 'info')
    try {
      const result = await updateAllBlocklists()
      if (result.warnings.length > 0) {
        blocklistUpdateWarning.value = result.warnings.join(' ')
        showToast(
          'Blocklists aplicadas com aviso; confira os detalhes.',
          'warn',
        )
      } else {
        showToast('Blocklists DNS atualizadas', 'ok')
      }
      await Promise.allSettled([
        loadBlocklists(),
        loadStats(),
        loadOverrides(),
      ])
    } catch (error) {
      blocklistUpdateError.value = errorMessage(error)
      showToast(`Erro ao atualizar: ${blocklistUpdateError.value}`, 'warn')
    } finally {
      syncBusy.value = false
    }
  }

  async function addDnsList() {
    const name = newListName.value.trim()
    const url = newListURL.value.trim()
    if (!name) {
      showToast('Informe um nome para identificar a lista.', 'warn')
      await nextTick()
      newListNameInput.value?.focus()
      return
    }
    if (!url) {
      showToast('Informe o endereço HTTPS da lista.', 'warn')
      await nextTick()
      newListInput.value?.focus()
      return
    }
    try {
      const parsedURL = new URL(url)
      if (parsedURL.protocol !== 'https:' || !parsedURL.hostname) {
        throw new Error('invalid URL')
      }
    } catch {
      showToast('Use um endereço HTTPS válido para a lista.', 'warn')
      await nextTick()
      newListInput.value?.focus()
      return
    }
    if (addListBusy.value || updateAllBusy.value) return

    addListBusy.value = true
    try {
      await createDnsBlocklist({
        name,
        url,
        category: 'dns',
        format: newListFormat.value,
      })
      newListName.value = ''
      newListURL.value = ''
      newListFormat.value = 'auto'
      showToast('Lista adicionada com sucesso!', 'ok')
      await loadBlocklists()
      await syncDnsLists()
    } catch (error) {
      showToast(`Erro ao adicionar: ${errorMessage(error)}`, 'warn')
    } finally {
      addListBusy.value = false
    }
  }

  async function toggleBlocklist(blocklist: DnsBlocklist) {
    if (isBlocklistBusy(blocklist.id) || updateAllBusy.value) return
    setBlocklistBusy(blocklist.id, true)
    try {
      await toggleDnsBlocklist(blocklist.id, !blocklist.enabled)
      showToast(
        blocklist.enabled ? 'Blocklist desativada' : 'Blocklist ativada',
        'ok',
      )
      await loadBlocklists()
    } catch (error) {
      showToast(`Erro ao alterar lista: ${errorMessage(error)}`, 'warn')
    } finally {
      setBlocklistBusy(blocklist.id, false)
    }
  }

  async function updateBlocklist(blocklist: DnsBlocklist) {
    if (isBlocklistBusy(blocklist.id) || updateAllBusy.value) return
    setBlocklistBusy(blocklist.id, true)
    blocklistUpdateError.value = ''
    blocklistUpdateWarning.value = ''
    try {
      const result = await updateDnsBlocklist(blocklist.id)
      if (result.warnings.length > 0) {
        blocklistUpdateWarning.value = result.warnings.join(' ')
        showToast(
          `${blocklist.name} atualizada com aviso.`,
          'warn',
        )
      } else {
        showToast(`${blocklist.name} atualizada.`, 'ok')
      }
      await Promise.allSettled([loadBlocklists(), loadStats()])
    } catch (error) {
      blocklistUpdateError.value = errorMessage(error)
      showToast(
        `Erro ao atualizar lista: ${blocklistUpdateError.value}`,
        'warn',
      )
    } finally {
      setBlocklistBusy(blocklist.id, false)
    }
  }

  async function addOverride(type: DnsOverrideType) {
    const domain =
      type === 'white'
        ? whitelistInput.value.trim()
        : blacklistInput.value.trim()
    if (!domain) {
      await nextTick()
      if (type === 'white') whitelistField.value?.focus()
      else blacklistField.value?.focus()
      return
    }
    if (overrideAddBusy.value) return

    overrideAddBusy.value = type
    try {
      await createDnsOverride(domain, type)
      if (type === 'white') whitelistInput.value = ''
      else blacklistInput.value = ''
      showToast(
        'Domínio adicionado e política DNS aplicada.',
        'ok',
      )
      await loadOverrides()
    } catch (error) {
      showToast(`Erro ao adicionar override: ${errorMessage(error)}`, 'warn')
    } finally {
      overrideAddBusy.value = null
    }
  }

  async function removeOverride(override: DnsOverride) {
    if (isOverrideBusy(override.id)) return
    setOverrideBusy(override.id, true)
    try {
      await deleteDnsOverride(override.id)
      showToast(
        'Domínio removido e política DNS aplicada.',
        'ok',
      )
      await loadOverrides()
    } catch (error) {
      showToast(`Erro ao remover: ${errorMessage(error)}`, 'warn')
    } finally {
      setOverrideBusy(override.id, false)
    }
  }

  async function allowDnsEvent(event: DnsEvent) {
    if (
      !event.blocked ||
      isEventBusy(event.domain) ||
      updateAllBusy.value
    ) {
      return
    }
    const domain = normalizedDomain(event.domain)
    if (!domain) return
    if (isEventDomainWhitelisted(domain)) {
      showToast(`${domain} já está na lista de permissões DNS.`, 'info')
      return
    }
    const accepted = await requestConfirmation({
      title: 'Permitir este domínio?',
      message: `O domínio ${domain} será adicionado à lista de permissões DNS e a política do Unbound será recompilada imediatamente.`,
      confirmLabel: 'Permitir domínio',
      tone: 'default',
    })
    if (!accepted) return

    setEventBusy(domain, true)
    let overrideCreated = false
    try {
      await createDnsOverride(domain, 'white')
      overrideCreated = true
      await updateAllBlocklists()
      await Promise.allSettled([
        loadOverrides(),
        loadBlocklists(),
        loadStats(),
        loadEvents(),
      ])
      showToast(`${domain} foi permitido e a política DNS foi aplicada.`, 'ok')
    } catch (error) {
      if (overrideCreated) {
        await loadOverrides()
        showToast(
          `A permissão foi salva, mas não foi possível aplicar a política: ${errorMessage(error)}`,
          'warn',
        )
      } else {
        showToast(
          `Não foi possível permitir o domínio: ${errorMessage(error)}`,
          'warn',
        )
      }
    } finally {
      setEventBusy(domain, false)
    }
  }

  function syncSidebarStatus() {
    const sidebarDot = document.getElementById('dns-sidebar-dot')
    if (!sidebarDot) return
    sidebarDot.className =
      serviceStatus.value === 'active'
        ? 'status-indicator online'
        : 'status-indicator'
  }

  function syncPageActivity() {
    const active = Boolean(pageRoot.value?.classList.contains('active'))
    if (active === pageActive.value) return

    pageActive.value = active
    if (active) {
      void loadPage()
      startRefreshTimer()
    } else {
      stopRefreshTimer()
    }
  }

  watch(serviceStatus, syncSidebarStatus, { immediate: true })
  watch(
    [eventFilter, eventSearch, eventPageSize],
    () => {
      eventCurrentPage.value = 1
    },
  )
  watch(eventTotalPages, (totalPages) => {
    if (eventCurrentPage.value > totalPages) {
      eventCurrentPage.value = totalPages
    }
  })

  onMounted(() => {
    if (!pageRoot.value) return
    activeObserver = new MutationObserver(syncPageActivity)
    activeObserver.observe(pageRoot.value, {
      attributes: true,
      attributeFilter: ['class'],
    })
    syncPageActivity()
  })

  onBeforeUnmount(() => {
    activeObserver?.disconnect()
    stopRefreshTimer()
    if (serviceRefreshTimer) window.clearTimeout(serviceRefreshTimer)
    if (toastTimer) window.clearTimeout(toastTimer)
  })

  return {
    pageRoot,
    newListNameInput,
    newListInput,
    whitelistField,
    blacklistField,
    activeTab,
    serviceStatus,
    statusReady,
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
    blocklistUpdateWarning,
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
  }
}
