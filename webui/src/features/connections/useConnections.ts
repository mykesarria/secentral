import {
  computed,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
  watch,
} from 'vue'

import {
  applyDNSBlocklists,
  applyFirewallRules,
  createDNSBlock,
  createFirewallRule,
  fetchConnectionSnapshot,
  fetchConnectionTimeline,
} from './connections.api'
import {
  csvCell,
  directionPresentation,
  dnsSourceLabel,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatRate,
  hostSourceLabel,
  isLocalMachineConnection,
  normalizeConnection,
  normalizeFirewallEvent,
  normalizeMode,
  policyTooltip,
  quickBlockRule,
  stateClass,
  toLocalDateTimeInput,
} from './connections.utils'
import type {
  Connection,
  ConnectionBlockKind,
  ConnectionDetailSection,
  ConnectionFilters,
  ConnectionSnapshot,
  ConnectionStats,
  ConnectionTopItem,
  FilterPill,
  OperatingMode,
  ToastType,
} from './types'
import {
  mergeConnectionTimelines,
  timelineFromConnections,
  useConnectionChart,
} from './useConnectionChart'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

interface PaginationLink {
  key: string
  label: string
  page?: number
  active: boolean
}

function connectionWeight(connection: Connection): number {
  return connection.record_type === 'firewall_event'
    ? Math.max(1, Math.round(connection.event_count))
    : 1
}

function paginationLinks(
  currentPage: number,
  totalPages: number,
): PaginationLink[] {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, index) => {
      const page = index + 1
      return {
        key: `page-${page}`,
        label: String(page),
        page,
        active: page === currentPage,
      }
    })
  }

  const pages = new Set<number>([
    1,
    totalPages,
    currentPage - 2,
    currentPage - 1,
    currentPage,
    currentPage + 1,
    currentPage + 2,
  ])
  const sorted = [...pages]
    .filter((page) => page >= 1 && page <= totalPages)
    .sort((left, right) => left - right)
  const links: PaginationLink[] = []
  let previous = 0
  for (const page of sorted) {
    if (page - previous > 1) {
      links.push({
        key: `gap-${previous}-${page}`,
        label: '…',
        active: false,
      })
    }
    links.push({
      key: `page-${page}`,
      label: String(page),
      page,
      active: page === currentPage,
    })
    previous = page
  }
  return links
}

function summarizeTopConnections(
  connections: readonly Connection[],
): ConnectionTopItem[] {
  const grouped = new Map<string, ConnectionTopItem>()
  for (const connection of connections) {
    const domain = connection.domain
      .trim()
      .toLowerCase()
      .replace(/\.$/, '')
    const remoteIP = connection.remote_ip.trim()
    const key = domain ? `domain:${domain}` : remoteIP ? `ip:${remoteIP}` : ''
    if (!key) continue

    const current = grouped.get(key)
    if (current) {
      current.count += connectionWeight(connection)
      current.bytes += connection.bytes_up + connection.bytes_dn
      if (!current.service && connection.service) {
        current.service = connection.service
      }
      continue
    }
    grouped.set(key, {
      domain,
      remote_ip: remoteIP,
      service: connection.service,
      count: connectionWeight(connection),
      bytes: connection.bytes_up + connection.bytes_dn,
    })
  }
  return [...grouped.values()]
    .sort(
      (left, right) =>
        right.count - left.count ||
        right.bytes - left.bytes ||
        (left.domain || left.remote_ip).localeCompare(
          right.domain || right.remote_ip,
        ),
    )
    .slice(0, 25)
}

function normalizeTopConnection(item: ConnectionTopItem): ConnectionTopItem {
  const count = Number(item.count)
  const bytes = Number(item.bytes)
  return {
    domain: String(item.domain || ''),
    remote_ip: String(item.remote_ip || ''),
    service: String(item.service || ''),
    count: Number.isFinite(count) && count > 0 ? Math.round(count) : 0,
    bytes: Number.isFinite(bytes) && bytes > 0 ? bytes : 0,
  }
}

function mergeTopConnections(
  primary: readonly ConnectionTopItem[],
  extra: readonly ConnectionTopItem[],
): ConnectionTopItem[] {
  const merged = new Map<string, ConnectionTopItem>()
  for (const raw of [...primary, ...extra]) {
    const item = normalizeTopConnection(raw)
    const domain = item.domain.trim().toLowerCase().replace(/\.$/, '')
    const remoteIP = item.remote_ip.trim()
    const key = domain ? `domain:${domain}` : remoteIP ? `ip:${remoteIP}` : ''
    if (!key) continue
    const current = merged.get(key)
    if (current) {
      current.count += item.count
      current.bytes += item.bytes
      if (!current.service && item.service) current.service = item.service
      continue
    }
    merged.set(key, { ...item, domain, remote_ip: remoteIP })
  }
  return [...merged.values()]
    .sort(
      (left, right) =>
        right.count - left.count ||
        right.bytes - left.bytes ||
        (left.domain || left.remote_ip).localeCompare(
          right.domain || right.remote_ip,
        ),
    )
    .slice(0, 25)
}

export function useConnections() {
  const pageRoot = ref<HTMLElement | null>(null)
  const pageActive = ref(false)
  const loading = ref(false)
  const allConnections = ref<Connection[]>([])
  const snapshot = ref<ConnectionSnapshot>({})
  const mode = ref<OperatingMode>('host')
  const liveEnabled = ref(true)
  const loadError = ref('')

  const filters = reactive<ConnectionFilters>({
    source: 'connection',
    search: '',
    proto: '',
    direction: '',
    state: '',
    client: '',
    remotePort: '',
    domainOnly: false,
    showLocal: false,
    sort: 'recent',
    limit: 50,
    timeRange: 'live',
    customFrom: '',
    customTo: '',
  })

  const detailsOpen = ref(false)
  const detailsConnection = ref<Connection | null>(null)
  const blockOpen = ref(false)
  const blockConnection = ref<Connection | null>(null)
  const blockBusy = ref(false)
  const activeBlockKind = ref<ConnectionBlockKind | null>(null)

  const toastVisible = ref(false)
  const toastMessage = ref('')
  const toastType = ref<ToastType>('ok')

  // ── NFLOG section state (separate from main table, visible by default) ──
  const nflogVisible = ref(true)
  const nflogSearch = ref('')
  const nflogProto = ref('')
  const nflogAction = ref('')
  const chartLoading = ref(false)
  const chartError = ref('')
  const currentPage = ref(1)
  const topPage = ref(1)
  const historicalTopConnections = ref<ConnectionTopItem[]>([])
  const isLiveRange = computed(() => filters.timeRange === 'live')
  const {
    protocolCanvas,
    directionCanvas,
    serviceCanvas,
    protocolLegend,
    directionLegend,
    serviceLegend,
    protocolHasData,
    directionHasData,
    serviceHasData,
    serviceTotal,
    tcpStateSummary,
    tcpStateDetail,
    chartResolutionLabel,
    toggleLineSeries,
    toggleServiceSeries,
    resetLive,
    setLiveConnections,
    setTimeline,
  } = useConnectionChart(pageActive, isLiveRange, liveEnabled)

  let pollTimer: number | undefined
  let toastTimer: number | undefined
  let timelineReloadTimer: number | undefined
  let timelineRequest = 0
  let activeObserver: MutationObserver | undefined
  let loadQueued = false

  const localConnectionCount = computed(
    () => allConnections.value.filter(isLocalMachineConnection).length,
  )

  const filteredConnections = computed(() => {
    const search = filters.search.toLowerCase().trim()
    const client = filters.client.toLowerCase().trim()
    const remotePort = filters.remotePort.trim()

    const result = allConnections.value.filter((connection) => {
      const protocol = connection.protocol.toLowerCase()
      const direction = connection.direction.toLowerCase()
      const domain = connection.domain.toLowerCase()

      if (filters.source && connection.record_type !== filters.source) {
		return false
	  }

      if (!filters.showLocal && isLocalMachineConnection(connection)) {
        return false
      }
      if (filters.domainOnly && !domain) return false
      if (filters.proto && protocol !== filters.proto.toLowerCase()) return false
      if (filters.direction && !direction.includes(filters.direction)) {
        return false
      }
      if (
        filters.state &&
        connection.state.toUpperCase() !== filters.state.toUpperCase()
      ) {
        return false
      }
	  const filterClientIP =
		connection.record_type === 'firewall_event'
		  ? connection.src
		  : connection.client_ip
	  if (client && !filterClientIP.toLowerCase().includes(client)) {
        return false
      }
      if (remotePort && connection.service_port !== remotePort) return false
      if (search) {
        const haystack = [
          protocol,
          direction,
          connection.client_ip,
          connection.client_port,
          connection.remote_ip,
          connection.remote_port,
          connection.remote_host,
          connection.remote_host_source,
          connection.local_host,
          connection.service_port,
          domain,
          ...connection.dns_aliases,
          connection.service,
          connection.state,
          connection.process_name,
          connection.process_user,
          connection.src,
          connection.dst,
          connection.src_port,
          connection.dst_port,
		  connection.record_type,
		  connection.event_label,
		  connection.event_kind,
		  connection.event_action,
		  connection.event_reason,
		  connection.event_rule_id,
		  connection.event_rule_name,
		  connection.event_chain,
		  connection.event_input_interface,
		  connection.event_output_interface,
        ]
          .join(' ')
          .toLowerCase()
        if (!haystack.includes(search)) return false
      }
      return true
    })

    return result.sort((left, right) => {
      const leftTime = connectionSortTime(left)
      const rightTime = connectionSortTime(right)
      switch (filters.sort) {
        case 'recent':
          return rightTime - leftTime
        case 'oldest':
          return leftTime - rightTime
        case 'bytes':
          return (
            right.bytes_up +
            right.bytes_dn -
            (left.bytes_up + left.bytes_dn)
          )
        case 'rate':
          return (
            right.rate_up_bps +
            right.rate_dn_bps -
            (left.rate_up_bps + left.rate_dn_bps)
          )
        case 'duration':
          return right.duration_seconds - left.duration_seconds
        case 'domain':
          return (left.domain || '~').localeCompare(right.domain || '~')
        case 'client':
          return left.client_ip.localeCompare(right.client_ip)
        case 'remote':
          return left.remote_ip.localeCompare(right.remote_ip)
      }
      return 0
    })
  })

  const totalPages = computed(() =>
    Math.max(
      1,
      Math.ceil(filteredConnections.value.length / filters.limit),
    ),
  )
  const pageOffset = computed(
    () => (currentPage.value - 1) * filters.limit,
  )
  const visibleConnections = computed(() =>
    filteredConnections.value.slice(
      pageOffset.value,
      pageOffset.value + filters.limit,
    ),
  )
  const connectionPageLinks = computed(() =>
    paginationLinks(currentPage.value, totalPages.value),
  )

  const topConnections = computed(() =>
    isLiveRange.value || filters.source === 'firewall_event'
      ? summarizeTopConnections(filteredConnections.value)
      : historicalTopConnections.value,
  )
  const topPageSize = 5
  const topPageCount = computed(() =>
    Math.max(1, Math.ceil(topConnections.value.length / topPageSize)),
  )
  const visibleTopConnections = computed(() => {
    const offset = (topPage.value - 1) * topPageSize
    return topConnections.value.slice(offset, offset + topPageSize)
  })
  const topPageNumbers = computed(() =>
    Array.from(
      { length: topPageCount.value },
      (_, index) => index + 1,
    ),
  )
  const topHasData = computed(() => topConnections.value.length > 0)

  const hiddenLocalCount = computed(() =>
    filters.showLocal ? 0 : localConnectionCount.value,
  )

  const stats = computed<ConnectionStats>(() => {
    // Summary cards describe the current result set. Selecting ESTABLISHED,
    // TCP or any other filter therefore updates every count consistently.
    const connections = filteredConnections.value
    return {
      total: connections.reduce(
        (total, connection) => total + connectionWeight(connection),
        0,
      ),
      domain: connections
        .filter((connection) => Boolean(connection.domain))
        .reduce(
          (total, connection) => total + connectionWeight(connection),
          0,
        ),
      blocked: connections.filter(
        (connection) => connection.policy_status.toLowerCase() === 'blocked',
      ).reduce(
        (total, connection) => total + connectionWeight(connection),
        0,
      ),
      outbound: connections
        .filter((connection) => connection.direction.includes('outbound'))
        .reduce(
          (total, connection) => total + connectionWeight(connection),
          0,
        ),
      inbound: connections
        .filter((connection) => connection.direction.includes('inbound'))
        .reduce(
          (total, connection) => total + connectionWeight(connection),
          0,
        ),
      tcp: connections
        .filter((connection) => connection.protocol === 'tcp')
        .reduce(
          (total, connection) => total + connectionWeight(connection),
          0,
        ),
      udp: connections
        .filter((connection) => connection.protocol === 'udp')
        .reduce(
          (total, connection) => total + connectionWeight(connection),
          0,
        ),
      firewallEvents: connections
        .filter((connection) => connection.record_type === 'firewall_event')
        .reduce(
          (total, connection) => total + connectionWeight(connection),
          0,
        ),
    }
  })

  const totalLabel = computed(() => {
	if (filters.source === 'firewall_event') return 'Eventos do firewall'
	if (!filters.source && stats.value.firewallEvents > 0) {
	  return filters.timeRange === 'live' ? 'Registros ativos' : 'Registros no período'
	}
    if (filters.timeRange === 'live') {
      return filters.showLocal ? 'Conexões ativas' : 'Conexões externas'
    }
    return filters.showLocal ? 'Conexões no período' : 'Conexões externas'
  })

  const countLabel = computed(() => {
    const total = filteredConnections.value.length
    const first = total ? pageOffset.value + 1 : 0
    const last = total
      ? pageOffset.value + visibleConnections.value.length
      : 0
    const base = total
	  ? `página ${currentPage.value} de ${totalPages.value} · mostrando ${first.toLocaleString('pt-BR')}–${last.toLocaleString('pt-BR')} de ${total.toLocaleString('pt-BR')} registros`
	  : 'nenhum registro para exibir'
    return hiddenLocalCount.value
      ? `${base} · ${hiddenLocalCount.value.toLocaleString('pt-BR')} locais ocultas`
      : base
  })

  const chartPeriodLabel = computed(() =>
    isLiveRange.value
      ? chartResolutionLabel.value
      : `${timeRangeLabel()} · ${chartResolutionLabel.value}`,
  )
  const chartStatusLabel = computed(() =>
    chartLoading.value
      ? 'agregando'
      : isLiveRange.value
        ? liveEnabled.value
          ? 'live'
          : 'pausado'
        : 'histórico',
  )
  const chartEmptyMessage = computed(() =>
    filters.source === 'firewall_event'
      ? 'Nenhum evento do firewall corresponde à seleção.'
      : isLiveRange.value
        ? 'Aguardando conexões para esta seleção.'
        : 'Nenhum fluxo encerrado corresponde à seleção.',
  )
  const serviceEmptyMessage = computed(() =>
    isLiveRange.value
      ? 'Nenhum serviço de rede ativo nesta seleção.'
      : 'Nenhum serviço de rede foi observado no período.',
  )

  const hasFilters = computed(
    () =>
      Boolean(filters.source && filters.source !== 'connection') ||
      Boolean(filters.search) ||
      Boolean(filters.proto) ||
      Boolean(filters.direction) ||
      Boolean(filters.state) ||
      Boolean(filters.client) ||
      Boolean(filters.remotePort) ||
      filters.domainOnly,
  )

  const emptyMessage = computed(() => {
    if (!hasFilters.value && hiddenLocalCount.value) {
      return `${hiddenLocalCount.value.toLocaleString('pt-BR')} conexões locais estão ocultas. Use “Mostrar conexões locais” para visualizá-las.`
    }
    if (hasFilters.value) {
      return 'Nenhuma conexão corresponde aos filtros aplicados.'
    }
    return filters.timeRange === 'live'
	  ? filters.source === 'firewall_event'
		? 'Nenhum evento recente foi emitido pelo nftables.'
		: 'Nenhuma conexão ativa no conntrack.'
	  : 'Nenhum registro encontrado para o período.'
  })

  const gatewayMode = computed(() => mode.value === 'gateway')
  const modePill = computed(() => (gatewayMode.value ? 'GATEWAY' : 'HOST'))
  const modeTitle = computed(() =>
    gatewayMode.value
      ? 'Proteção da rede na borda'
      : 'Proteção deste equipamento',
  )
  const modeDescription = computed(() => {
    if (gatewayMode.value) {
      const prefixes = (snapshot.value.lan_prefixes || []).join(', ')
      const protectedInterfaces = (snapshot.value.lan_interfaces || [snapshot.value.lan_interface])
        .filter(Boolean)
        .join(', ')
      const internal = prefixes
        ? `Redes internas ${protectedInterfaces || '—'} (${prefixes})`
        : `Redes internas ${protectedInterfaces || '—'}`
      const interfaces = `${internal} · WAN ${snapshot.value.wan_interface || '—'}`
      return `O endpoint protegido pertence a uma rede interna gerenciada. ${interfaces}.`
    }
    return `O endpoint protegido é o próprio sistema operacional. Interface ${snapshot.value.host_interface || 'automática'}.`
  })
  const clientHeader = computed(() =>
    gatewayMode.value ? 'Origem protegida' : 'Endpoint local',
  )
  const clientFilterLabel = computed(() =>
	filters.source === 'firewall_event'
	  ? 'IP de origem observado'
	  : gatewayMode.value
		? 'IP da origem protegida'
		: 'IP do endpoint local',
  )

  const dnsStatus = computed(() => {
    const dns = snapshot.value.dns_correlation || {}
    const tapEntries = Number(dns.dnstap_entries || 0)
    const cacheEntries = Number(dns.unbound_entries || 0)
    if (dns.dnstap_running && Number(dns.dnstap_streams || 0) > 0) {
      return `${tapEntries.toLocaleString('pt-BR')} observações dnstap por cliente`
    }
    if (dns.dnstap_running) {
      return 'Receptor dnstap ativo · aguardando o Unbound'
    }
    if (dns.dnstap_enabled && dns.dnstap_last_error) {
      return `dnstap indisponível · fallback com ${cacheEntries.toLocaleString('pt-BR')} entradas`
    }
    if (cacheEntries) {
      return `${cacheEntries.toLocaleString('pt-BR')} respostas no cache do Unbound`
    }
    if (dns.unbound_last_error) {
      return 'Cache do Unbound indisponível · consulte o diagnóstico DNS'
    }
    if (dns.dnstap_enabled) return 'dnstap aguardando respostas DNS'
    return 'Correlação DNS indisponível'
  })

  function isDNSCorrelationEligible(connection: Connection): boolean {
    if (connection.record_type !== 'connection' || connection.dns_flow) return false
    if (connection.service_port === '53' || connection.service_port === '853') return false
    const direction = connection.direction.toLowerCase()
    if (gatewayMode.value) return direction === 'outbound' || direction === 'lateral'
    return direction === 'outbound' || direction === 'local-outbound'
  }

  function isPublicResolverAddress(value: string): boolean {
    const ip = value.trim().toLowerCase()
    const octets = ip.split('.').map((item) => Number(item))
    if (octets.length === 4 && octets.every((item) => Number.isInteger(item) && item >= 0 && item <= 255)) {
      if (octets[0] === 10 || octets[0] === 127 || octets[0] >= 224) return false
      if (octets[0] === 169 && octets[1] === 254) return false
      if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return false
      if (octets[0] === 192 && octets[1] === 168) return false
      return true
    }
    return ip.includes(':') && !ip.startsWith('fc') && !ip.startsWith('fd') &&
      !ip.startsWith('fe80:') && ip !== '::1'
  }

  const highConfidenceConnectionCount = computed(
    () => allConnections.value.filter(
      (connection) => isDNSCorrelationEligible(connection) &&
        connection.dns_confidence.toLowerCase() === 'high',
    ).length,
  )

  const externalClassicDNSCount = computed(
    () => allConnections.value.filter((connection) => {
      const direction = connection.direction.toLowerCase()
      return gatewayMode.value &&
        (direction === 'outbound' || direction === 'lateral') &&
        connection.service_port === '53' &&
        isPublicResolverAddress(connection.remote_ip)
    }).length,
  )

  const externalDoTConnectionCount = computed(
    () =>
      allConnections.value.filter((connection) => {
        const direction = connection.direction.toLowerCase()
        return (
          gatewayMode.value &&
          !direction.startsWith('local-') &&
          (direction === 'outbound' || direction === 'lateral') &&
          (connection.protocol.toLowerCase() === 'tcp' || connection.protocol.toLowerCase() === 'udp') &&
          connection.service_port === '853'
        )
      }).length,
  )

  const dnsNote = computed(() => {
    const correlation = snapshot.value.dns_correlation || {}
    if (gatewayMode.value && correlation.anti_bypass_configured && !correlation.anti_bypass_ready) {
      return `O Anti-Bypass está configurado, mas a política ativa ainda não foi confirmada${correlation.anti_bypass_error ? `: ${correlation.anti_bypass_error}` : '.'}`
    }
    if (gatewayMode.value && externalClassicDNSCount.value > 0) {
      const direct = externalClassicDNSCount.value.toLocaleString('pt-BR')
      const high = highConfidenceConnectionCount.value.toLocaleString('pt-BR')
      if (correlation.anti_bypass_ready) {
        return `${high} conexão(ões) elegíveis com DNS exato. ${direct} solicitação(ões) DNS clássico foram originalmente dirigidas a resolvedores públicos e capturadas pelo SECENTRAL; o conntrack preserva o destino original para auditoria.`
      }
      return `${high} conexão(ões) elegíveis com DNS exato. Há ${direct} solicitação(ões) DNS clássico para resolvedores públicos fora do Unbound; ative o Anti-Bypass para capturá-las.`
    }
    if (gatewayMode.value && externalDoTConnectionCount.value > 0) {
      const direct = externalDoTConnectionCount.value.toLocaleString('pt-BR')
      const high = highConfidenceConnectionCount.value.toLocaleString('pt-BR')
      return `${high} conexão(ões) elegíveis com DNS exato. Há ${direct} tentativa(s) DoT/DoQ externa(s); sem Anti-Bypass o domínio consultado permanece opaco, e com a política ativa novas tentativas são bloqueadas.`
    }
    if (gatewayMode.value && highConfidenceConnectionCount.value === 0) {
      return 'Nenhuma associação DNS de alta confiança nesta captura. No Gateway, ela surge quando um cliente LAN usa o DNS do SECENTRAL e abre uma conexão ao IP respondido.'
    }
    return (
      snapshot.value.dns_correlation?.accuracy_note ||
      'dnstap tem confiança alta; cache do Unbound é médio e PTR é baixo.'
    )
  })

  const showAccountingWarning = computed(
    () =>
      filters.timeRange === 'live' &&
      Object.prototype.hasOwnProperty.call(
        snapshot.value,
        'accounting_enabled',
      ) &&
      !snapshot.value.accounting_enabled,
  )

	const showFirewallEventWarning = computed(
	  () =>
		isLiveRange.value &&
		Boolean(snapshot.value.firewall_events) &&
		snapshot.value.firewall_events?.running === false,
	)
	const firewallEventStatus = computed(
	  () =>
		snapshot.value.firewall_events?.last_error ||
		'Coletor NFLOG do firewall indisponível.',
	)

  // ── NFLOG derived state ────────────────────────────────────────────────
  // Raw firewall events always come from allConnections (record_type = firewall_event).
  // They are filtered independently of the main connection table.
  const allNflogEvents = computed(() =>
    allConnections.value.filter(
      (connection) => connection.record_type === 'firewall_event',
    ),
  )

  const filteredNflogEvents = computed(() => {
    const search = nflogSearch.value.toLowerCase().trim()
    const proto = nflogProto.value.toLowerCase()
    const action = nflogAction.value.toLowerCase()
    return allNflogEvents.value.filter((connection) => {
      if (proto && connection.protocol.toLowerCase() !== proto) return false
      if (action && connection.event_action.toLowerCase() !== action) return false
      if (search) {
        const haystack = [
          connection.protocol,
          connection.src,
          connection.dst,
          connection.src_port,
          connection.dst_port,
          connection.event_action,
          connection.event_label,
          connection.event_rule_name,
          connection.event_rule_id,
          connection.event_chain,
          connection.event_reason,
          connection.event_input_interface,
          connection.event_output_interface,
          connection.direction,
        ]
          .join(' ')
          .toLowerCase()
        if (!haystack.includes(search)) return false
      }
      return true
    })
  })

  const nflogCount = computed(() => allNflogEvents.value.reduce(
    (total, connection) => total + Math.max(1, Math.round(connection.event_count)),
    0,
  ))

  const conntrackFlowCount = computed(() => allConnections.value.filter(
    (connection) => connection.record_type === 'connection',
  ).length)
  const protectedEndpointCount = computed(() => new Set(
    allConnections.value
      .filter((connection) => connection.record_type === 'connection')
      .map((connection) => connection.client_ip)
      .filter(Boolean),
  ).size)
  const identifiedProcessCount = computed(() => new Set(
    allConnections.value
      .filter((connection) => connection.record_type === 'connection' && connection.process_pid > 0)
      .map((connection) => connection.process_pid),
  ).size)
  const dnsEligibleCount = computed(() => allConnections.value.filter(isDNSCorrelationEligible).length)
  const exactDNSCount = computed(() => allConnections.value.filter(
    (connection) => isDNSCorrelationEligible(connection) &&
      connection.dns_confidence.toLowerCase() === 'high',
  ).length)
  const captureUpdatedLabel = computed(() => snapshot.value.generated_at
    ? `Amostra ${formatDateTime(snapshot.value.generated_at)}`
    : 'Aguardando primeira amostra')
  const captureWarning = computed(() => snapshot.value.classification_warning || '')
  const captureSignals = computed(() => {
    if (!isLiveRange.value) {
      return [
        {
          id: 'history',
          label: 'Histórico persistido',
          value: `${conntrackFlowCount.value.toLocaleString('pt-BR')} fluxo(s)`,
          detail: 'Conexões encerradas e amostras consolidadas no período selecionado.',
          tone: 'ok',
        },
        {
          id: 'scope',
          label: gatewayMode.value ? 'Endpoints da LAN' : 'Origem local',
          value: gatewayMode.value
            ? `${protectedEndpointCount.value.toLocaleString('pt-BR')} endpoint(s)`
            : `${identifiedProcessCount.value.toLocaleString('pt-BR')} processo(s)`,
          detail: 'Escopo calculado a partir dos registros encontrados no período.',
          tone: 'neutral',
        },
        {
          id: 'dns',
          label: 'DNS de alta confiança',
          value: `${exactDNSCount.value.toLocaleString('pt-BR')} registro(s)`,
          detail: 'Correlação preservada no momento em que o fluxo foi observado.',
          tone: exactDNSCount.value > 0 ? 'ok' : 'neutral',
        },
        {
          id: 'nflog',
          label: 'Eventos NFLOG',
          value: `${nflogCount.value.toLocaleString('pt-BR')} ocorrência(s)`,
          detail: 'Bloqueios e rejeições persistidos no período, sem payload.',
          tone: 'neutral',
        },
      ] as const
    }

    const accountingKnown = Object.prototype.hasOwnProperty.call(snapshot.value, 'accounting_enabled')
    const accountingReady = !accountingKnown || snapshot.value.accounting_enabled !== false
    const classificationReady = snapshot.value.classification_ready !== false
    const firewall = snapshot.value.firewall_events
    const dropped = Number(firewall?.dropped || 0)
    const eligible = dnsEligibleCount.value
    const exact = exactDNSCount.value
    return [
      {
        id: 'conntrack',
        label: 'Kernel / conntrack',
        value: `${conntrackFlowCount.value.toLocaleString('pt-BR')} fluxo(s)`,
        detail: accountingReady
          ? 'Tuplas, bytes, pacotes e velocidade disponíveis.'
          : 'Tuplas presentes; contadores do kernel estão desativados.',
        tone: accountingReady ? 'ok' : 'warn',
      },
      {
        id: 'scope',
        label: gatewayMode.value ? 'Escopo das redes internas' : 'Atribuição local',
        value: gatewayMode.value
          ? `${protectedEndpointCount.value.toLocaleString('pt-BR')} endpoint(s)`
          : `${identifiedProcessCount.value.toLocaleString('pt-BR')} processo(s)`,
        detail: gatewayMode.value
          ? (snapshot.value.lan_prefixes || []).join(', ') || 'Prefixos das redes internas ainda não detectados.'
          : 'Processos são correlacionados somente em conexões deste host.',
        tone: classificationReady ? 'ok' : 'warn',
      },
      {
        id: 'dns',
        label: 'DNS exato por endpoint',
        value: `${exact.toLocaleString('pt-BR')} de ${eligible.toLocaleString('pt-BR')}`,
        detail: snapshot.value.dns_correlation?.anti_bypass_ready
          ? 'Anti-Bypass ativo; DNS clássico da LAN converge para o Unbound.'
          : 'Alta confiança exige cliente, IP respondido e janela TTL compatíveis.',
        tone: snapshot.value.dns_correlation?.anti_bypass_configured &&
          !snapshot.value.dns_correlation?.anti_bypass_ready
          ? 'warn'
          : exact > 0 || eligible === 0 ? 'ok' : 'neutral',
      },
      {
        id: 'nflog',
        label: 'Firewall / NFLOG',
        value: firewall?.running
          ? `${nflogCount.value.toLocaleString('pt-BR')} ocorrência(s)`
          : 'Coletor indisponível',
        detail: dropped > 0
          ? `${dropped.toLocaleString('pt-BR')} agregado(s) antigo(s) descartados do buffer limitado.`
          : 'Bloqueios e rejeições, sem retenção de payload.',
        tone: firewall?.running ? (dropped > 0 ? 'warn' : 'ok') : 'warn',
      },
    ] as const
  })

  // Detection of reconnaissance / port scan suspects in NFLOG events
  const scanSuspects = computed(() => {
    const portMap = new Map<string, Set<string>>()
    for (const ev of allNflogEvents.value) {
      if (ev.event_action.toLowerCase() === 'drop' || ev.event_action.toLowerCase() === 'reject') {
        const src = ev.src || ev.client_ip
        const dstPort = String(ev.dst_port || ev.service_port || '')
        if (src && dstPort) {
          if (!portMap.has(src)) portMap.set(src, new Set())
          portMap.get(src)!.add(dstPort)
        }
      }
    }
    const suspects = new Set<string>()
    for (const [src, ports] of portMap.entries()) {
      if (ports.size >= 3) {
        suspects.add(src)
      }
    }
    return suspects
  })

  function isScanSuspect(connection: Connection): boolean {
    const src = connection.src || connection.client_ip
    return Boolean(src && scanSuspects.value.has(src))
  }

  function filterByTopTarget(item: ConnectionTopItem) {
    const target = item.domain || item.remote_ip
    if (!target) return
    filters.search = target
    currentPage.value = 1
    notify(`Filtrando conexões por "${target}"`, 'info')
  }

  async function copyText(text: string, label = 'Endereço') {
    if (!text || text === '—') return
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
      } else {
        const input = document.createElement('textarea')
        input.value = text
        document.body.appendChild(input)
        input.select()
        document.execCommand('copy')
        document.body.removeChild(input)
      }
      notify(`${label} copiado!`, 'ok')
    } catch {
      notify(`Não foi possível copiar ${label.toLowerCase()}.`, 'warn')
    }
  }

  const maxTrafficBytes = computed(() => {
    let max = 1
    for (const c of visibleConnections.value) {
      const bytes = (c.bytes_up || 0) + (c.bytes_dn || 0)
      if (bytes > max) max = bytes
    }
    return max
  })

  function trafficPercent(connection: Connection): number {
    const bytes = (connection.bytes_up || 0) + (connection.bytes_dn || 0)
    if (bytes <= 0) return 0
    return Math.min(100, Math.max(3, Math.round((bytes / maxTrafficBytes.value) * 100)))
  }

  function toggleNflogVisible() {
    nflogVisible.value = !nflogVisible.value
  }

  function clearNflogFilters() {
    nflogSearch.value = ''
    nflogProto.value = ''
    nflogAction.value = ''
  }

  const filterPills = computed<FilterPill[]>(() => {
    const pills: FilterPill[] = []
	if (filters.source && filters.source !== 'connection') {
	  pills.push({
		key: 'source',
		label:
		  filters.source === 'firewall_event'
			? 'origem: eventos do firewall'
			: 'origem: conexões',
		removable: true,
	  })
	}
    if (filters.proto) {
      pills.push({
        key: 'proto',
        label: `proto: ${filters.proto.toUpperCase()}`,
        removable: true,
      })
    }
    if (filters.direction) {
      pills.push({
        key: 'direction',
        label: `direção: ${filters.direction}`,
        removable: true,
      })
    }
    if (filters.state) {
      pills.push({
        key: 'state',
        label: `estado: ${filters.state}`,
        removable: true,
      })
    }
    if (filters.client) {
      pills.push({
        key: 'client',
        label: `protegido: ${filters.client}`,
        removable: true,
      })
    }
    if (filters.remotePort) {
      pills.push({
        key: 'remotePort',
        label: `serviço: ${filters.remotePort}`,
        removable: true,
      })
    }
    if (filters.search) {
      pills.push({
        key: 'search',
        label: `busca: ${filters.search}`,
        removable: true,
      })
    }
    if (filters.domainOnly) {
      pills.push({
        key: 'domainOnly',
        label: 'com domínio',
        removable: true,
      })
    }
    if (filters.showLocal) {
      pills.push({
        key: 'showLocal',
        label: 'incluindo conexões locais',
        removable: true,
      })
    }
    if (filters.timeRange !== 'live') {
      pills.push({
        key: 'timeRange',
        label: timeRangeLabel(),
        removable: false,
      })
    }
    return pills
  })

  const detailsSubtitle = computed(() => {
    const connection = detailsConnection.value
    if (!connection) return '—'
    const [symbol, label] = directionPresentation(connection.direction)
    return `${symbol} ${label} · ${connection.protocol.toUpperCase()} · ${connection.service || 'serviço desconhecido'}`
  })

  const detailsSections = computed<ConnectionDetailSection[]>(() => {
    const connection = detailsConnection.value
    if (!connection) return []
	if (connection.record_type === 'firewall_event') {
	  return [
		{
		  title: 'Decisão do nftables',
		  items: [
			{ label: 'Evento', value: connection.event_label },
			{ label: 'Ação', value: connection.event_action.toUpperCase() },
			{ label: 'Regra', value: connection.event_rule_name || connection.event_rule_id },
			{ label: 'ID da regra', value: connection.event_rule_id, mono: true },
			{ label: 'Motivo', value: firewallEventReasonLabel(connection.event_reason) },
			{ label: 'Cadeia', value: connection.event_chain, mono: true },
			{
			  label: 'Interfaces',
			  value: `${connection.event_input_interface || '—'} → ${connection.event_output_interface || '—'}`,
			  mono: true,
			},
		  ],
		},
		{
		  title: 'Pacote observado',
		  items: [
			{ label: 'Origem', value: endpoint(connection.src, connection.src_port), mono: true },
			{ label: 'Destino', value: endpoint(connection.dst, connection.dst_port), mono: true },
			{ label: 'Protocolo', value: connection.protocol.toUpperCase() },
			{ label: 'Flags TCP', value: connection.event_tcp_flags || '—' },
			{
			  label: 'ICMP tipo/código',
			  value:
				connection.event_icmp_type >= 0
				  ? `${connection.event_icmp_type}/${Math.max(connection.event_icmp_code, 0)}`
				  : '—',
			},
		  ],
		},
		{
		  title: 'Agregação',
		  items: [
			{ label: 'Primeira ocorrência', value: formatDateTime(connection.first_seen) },
			{ label: 'Última ocorrência', value: formatDateTime(connection.last_seen) },
			{ label: 'Ocorrências', value: connection.event_count.toLocaleString('pt-BR') },
			{ label: 'Bytes observados', value: formatBytes(connection.event_bytes) },
		  ],
		},
	  ]
	}
    return [
      {
        title: 'Visão normalizada',
        items: [
          {
            label: gatewayMode.value ? 'Endpoint protegido' : 'Endpoint local',
            value: endpoint(connection.client_ip, connection.client_port),
            mono: true,
          },
          {
            label: 'Endpoint remoto',
            value: endpoint(connection.remote_ip, connection.remote_port),
            mono: true,
          },
          {
            label: 'Hostname remoto',
            value: connection.remote_host || 'Nome não identificado',
          },
          {
            label: 'Origem do hostname',
            value: connection.remote_host
              ? hostSourceLabel(connection)
              : 'Nenhuma',
          },
          {
            label: 'Confiança do hostname',
            value: connection.remote_host_confidence || 'Nenhuma',
          },
          {
            label: 'Hostname local',
            value: connection.local_host || 'Indisponível',
          },
          {
            label: 'Processo local',
            value: connection.process_name
              ? [
                  connection.process_name,
                  connection.process_user,
                  connection.process_pid
                    ? `PID ${connection.process_pid}`
                    : '',
                ]
                  .filter(Boolean)
                  .join(' · ')
              : 'Não identificado',
          },
          {
            label: 'Domínio associado',
            value: connection.domain || 'Sem associação',
          },
          { label: 'Serviço', value: connection.service },
          {
            label: 'Porta de serviço',
            value: connection.service_port,
            mono: true,
          },
          {
            label: 'Origem do DNS',
            value: connection.dns_source || 'Nenhuma',
          },
          {
            label: 'Confiança DNS',
            value: connection.dns_confidence || 'Nenhuma',
          },
          {
            label: 'Tipo da consulta',
            value: connection.dns_query_type || '—',
          },
          {
            label: 'CNAME / aliases',
            value: connection.dns_aliases.join(', ') || '—',
          },
          {
            label: 'Política atualmente aplicável',
            value:
              connection.policy_status === 'blocked'
                ? 'Bloqueado por regra configurada'
                : 'Permitido',
          },
          {
            label: 'Origem da política',
            value: connection.policy_source
              ? `${connection.policy_source}${
                  connection.policy_name
                    ? ` · ${connection.policy_name}`
                    : ''
                }`
              : 'Nenhuma regra de bloqueio correspondente',
          },
        ],
      },
      {
        title: 'Tuplas do conntrack',
        items: [
          {
            label: 'Original origem',
            value: endpoint(connection.src, connection.src_port),
            mono: true,
          },
          {
            label: 'Original destino',
            value: endpoint(connection.dst, connection.dst_port),
            mono: true,
          },
          {
            label: 'Resposta origem',
            value: endpoint(
              connection.reply_src,
              connection.reply_src_port,
            ),
            mono: true,
          },
          {
            label: 'Resposta destino',
            value: endpoint(
              connection.reply_dst,
              connection.reply_dst_port,
            ),
            mono: true,
          },
          {
            label: 'NAT detectado',
            value: connection.nat ? 'Sim' : 'Não',
          },
          { label: 'Estado', value: connection.state || '—' },
        ],
      },
      {
        title: 'Atividade',
        items: [
          {
            label: 'Primeira observação',
            value: formatDateTime(connection.first_seen),
          },
          {
            label: 'Última observação',
            value: formatDateTime(connection.last_seen),
          },
          {
            label: 'Duração',
            value: formatDuration(connection.duration_seconds),
          },
          { label: 'Timeout conntrack', value: `${connection.ttl || 0}s` },
          {
            label: 'Enviado',
            value: `${formatBytes(connection.bytes_up)} · ${connection.packets_up || 0} pacotes`,
          },
          {
            label: 'Recebido',
            value: `${formatBytes(connection.bytes_dn)} · ${connection.packets_dn || 0} pacotes`,
          },
        ],
      },
    ]
  })

  const reliableBlockDomain = computed(
    () =>
      Boolean(blockConnection.value?.domain) &&
      blockConnection.value?.dns_source.toLowerCase() !== 'ptr',
  )

  const blockSubtitle = computed(() => {
    const connection = blockConnection.value
    if (!connection) return 'Escolha o tipo de política.'
    return reliableBlockDomain.value
      ? `${connection.domain} · ${connection.remote_ip} · escolha entre política DNS ou firewall.`
      : `${connection.remote_ip} · domínio confiável não disponível; use bloqueio por IP ou fluxo.`
  })

  function connectionSortTime(connection: Connection): number {
    const value =
      filters.timeRange === 'live'
        ? connection.first_seen || connection.last_seen
        : connection.last_seen || connection.first_seen
    const timestamp = new Date(value || 0).getTime()
    return Number.isFinite(timestamp) ? timestamp : 0
  }

  function endpoint(address: string, port: string): string {
    if (!address) return '—'
    if (!port) return address
    return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`
  }

	function firewallEventReasonLabel(reason: string): string {
	  const labels: Record<string, string> = {
		policy: 'Regra explícita do firewall',
		'default-policy': 'Política padrão da cadeia',
		invalid: 'Estado de conexão inválido',
		blocklist: 'Lista de bloqueio de endereços IP',
	  }
	  return labels[reason] || reason || 'Decisão do firewall'
	}

  function timeRangeLabel(): string {
    if (filters.timeRange === 'custom') {
      return `${filters.customFrom || '—'} → ${filters.customTo || '—'}`
    }
    const labels: Partial<Record<ConnectionFilters['timeRange'], string>> = {
      '15': 'Últimos 15 minutos',
      '60': 'Última 1 hora',
      '360': 'Últimas 6 horas',
      '1440': 'Últimas 24 horas',
      '10080': 'Últimos 7 dias',
    }
    return labels[filters.timeRange] || 'Histórico'
  }

  function ensureCustomTimeDefaults() {
    if (filters.customFrom && filters.customTo) return
    const end = new Date()
    const start = new Date(end.getTime() - 60 * 60 * 1000)
    filters.customFrom = toLocalDateTimeInput(start)
    filters.customTo = toLocalDateTimeInput(end)
  }

  function selectedHistoryBounds(): [from: string, to: string] {
    const snapshotFrom = new Date(snapshot.value.from || '')
    const snapshotTo = new Date(snapshot.value.to || '')
    if (
      Number.isFinite(snapshotFrom.getTime()) &&
      Number.isFinite(snapshotTo.getTime()) &&
      snapshotFrom < snapshotTo
    ) {
      return [snapshotFrom.toISOString(), snapshotTo.toISOString()]
    }

    if (filters.timeRange === 'custom') {
      const customFrom = new Date(filters.customFrom)
      const customTo = new Date(filters.customTo)
      if (
        Number.isFinite(customFrom.getTime()) &&
        Number.isFinite(customTo.getTime()) &&
        customFrom < customTo
      ) {
        return [customFrom.toISOString(), customTo.toISOString()]
      }
    }

    const to = new Date()
    const minutes = Math.max(1, Number(filters.timeRange) || 60)
    const from = new Date(to.getTime() - minutes * 60 * 1000)
    return [from.toISOString(), to.toISOString()]
  }

  async function loadConnectionTimeline() {
    if (!pageActive.value || isLiveRange.value) return
    const request = ++timelineRequest
    chartLoading.value = true
    chartError.value = ''
    try {
      const firewallEvents = filteredConnections.value.filter(
        (connection) => connection.record_type === 'firewall_event',
      )
      if (filters.source === 'firewall_event') {
        const [from, to] = selectedHistoryBounds()
        const response = timelineFromConnections(
          firewallEvents,
          from,
          to,
          60,
        )
        if (request !== timelineRequest) return
        historicalTopConnections.value = summarizeTopConnections(
          firewallEvents,
        )
        setTimeline(response)
        return
      }

      let response = await fetchConnectionTimeline(filters)
      if (request !== timelineRequest) return
      if (!filters.source && firewallEvents.length > 0) {
        const eventTimeline = timelineFromConnections(
          firewallEvents,
          response.from,
          response.to,
          response.points.length || 60,
        )
        response = mergeConnectionTimelines(response, eventTimeline)
        response.top_connections = mergeTopConnections(
          response.top_connections || [],
          summarizeTopConnections(firewallEvents),
        )
      }
      historicalTopConnections.value = Array.isArray(
        response.top_connections,
      )
        ? response.top_connections.map(normalizeTopConnection)
        : []
      setTimeline(response)
    } catch (error) {
      if (request !== timelineRequest) return
      chartError.value = errorMessage(error)
    } finally {
      if (request === timelineRequest) chartLoading.value = false
    }
  }

  function scheduleTimelineReload() {
    if (timelineReloadTimer !== undefined) {
      window.clearTimeout(timelineReloadTimer)
    }
    chartLoading.value = true
    chartError.value = ''
    timelineReloadTimer = window.setTimeout(() => {
      timelineReloadTimer = undefined
      void loadConnectionTimeline()
    }, 450)
  }

  async function loadConnections() {
    if (!pageActive.value) return
    if (loading.value) {
      loadQueued = true
      return
    }

    loading.value = true
    loadError.value = ''
    try {
      const data = await fetchConnectionSnapshot(filters)
      const rawConnections = data.connections || []
	  const rawFirewallEvents = data.firewall_events?.events || []
      const inferredMode = normalizeMode(
        data.mode ||
          rawConnections.find((connection) => connection.mode)?.mode ||
          mode.value,
      )
      mode.value = inferredMode
      snapshot.value = data
	  allConnections.value = [
		...rawConnections.map((connection) =>
		  normalizeConnection(connection, inferredMode),
		),
		...rawFirewallEvents.map((event) =>
		  normalizeFirewallEvent(event, inferredMode),
		),
	  ]
      if (!isLiveRange.value) {
        await loadConnectionTimeline()
      }
    } catch (error) {
      console.error('Failed to load connections:', error)
      loadError.value = errorMessage(error)
    } finally {
      loading.value = false
      if (loadQueued && pageActive.value) {
        loadQueued = false
        void loadConnections()
      }
    }
  }

  function startPolling() {
    stopPolling()
    if (!pageActive.value) return
    void loadConnections()
    if (filters.timeRange !== 'live' || !liveEnabled.value) return
    pollTimer = window.setInterval(() => {
      if (pageActive.value) void loadConnections()
    }, 3000)
  }

  function stopPolling() {
    if (pollTimer !== undefined) {
      window.clearInterval(pollTimer)
      pollTimer = undefined
    }
    if (!pageActive.value) loadQueued = false
  }

  function syncPageActivity() {
    const active = Boolean(pageRoot.value?.classList.contains('active'))
    if (active === pageActive.value) return
    pageActive.value = active
    if (active) startPolling()
    else stopPolling()
  }

  function toggleLive() {
    if (filters.timeRange !== 'live') {
      notify(
        'A atualização automática só está disponível no modo ao vivo.',
        'warn',
      )
      return
    }
    liveEnabled.value = !liveEnabled.value
    if (liveEnabled.value) startPolling()
    else stopPolling()
  }

  function toggleLocalConnections() {
    filters.showLocal = !filters.showLocal
  }

  function toggleDomainOnly() {
    filters.domainOnly = !filters.domainOnly
  }

  function applyFilters() {
    if (filters.direction === 'local') filters.showLocal = true
  }

  function clearFilters() {
	filters.source = 'connection'
    filters.search = ''
    filters.proto = ''
    filters.direction = ''
    filters.state = ''
    filters.client = ''
    filters.remotePort = ''
    filters.domainOnly = false
    filters.showLocal = false
  }

  function clearFilter(key: string) {
    switch (key) {
	  case 'source':
		filters.source = 'connection'
		break
      case 'proto':
        filters.proto = ''
        break
      case 'direction':
        filters.direction = ''
        break
      case 'state':
        filters.state = ''
        break
      case 'client':
        filters.client = ''
        break
      case 'remotePort':
        filters.remotePort = ''
        break
      case 'search':
        filters.search = ''
        break
      case 'domainOnly':
        filters.domainOnly = false
        break
      case 'showLocal':
        filters.showLocal = false
        break
    }
  }

  function onCustomTimeChange() {
    if (
      filters.timeRange === 'custom' &&
      filters.customFrom &&
      filters.customTo
    ) {
      currentPage.value = 1
      topPage.value = 1
      timelineRequest++
      void loadConnections()
    }
  }

  function exportConnections(scope: 'all' | 'page' = 'all') {
    const list = scope === 'page' ? visibleConnections.value : filteredConnections.value
    if (!list.length) {
      notify('Nenhuma conexão disponível para exportação.', 'warn')
      return
    }

    notify(
      scope === 'page'
        ? `Exportando página atual (${list.length.toLocaleString('pt-BR')} registros)...`
        : `Exportando todos os registros filtrados (${list.length.toLocaleString('pt-BR')} conexões)...`,
      'info',
    )

    // Keep the stable/base CSV contract first. New identity/process diagnostics
    // are appended so existing consumers keep the familiar column order.
    const columns = [
      'Mode',
      'Direction',
      'Protocol',
      'ClientIP',
      'ClientPort',
      'RemoteIP',
      'RemotePort',
      'ServicePort',
      'Domain',
      'DNSAliases',
      'DNSQueryType',
      'DNSSource',
      'DNSConfidence',
      'PolicyStatus',
      'PolicySource',
      'PolicyName',
      'Service',
      'State',
      'NAT',
      'BytesUp',
      'BytesDn',
      'FirstSeen',
      'LastSeen',
      'RemoteHost',
      'RemoteHostSource',
      'RemoteHostConfidence',
      'RemoteHostObservedAt',
      'LocalHost',
      'DNSObservedAt',
      'ProcessPID',
      'ProcessUID',
      'ProcessName',
      'ProcessUser',
	  'RecordType',
	  'FirewallEvent',
	  'FirewallSourceIP',
	  'FirewallSourcePort',
	  'FirewallDestinationIP',
	  'FirewallDestinationPort',
	  'FirewallAction',
	  'FirewallRuleID',
	  'FirewallRuleName',
	  'FirewallChain',
	  'FirewallReason',
	  'FirewallInputInterface',
	  'FirewallOutputInterface',
	  'FirewallOccurrences',
    ]
    const rows = list.map((connection) => [
      connection.mode || mode.value,
      connection.direction,
      connection.protocol,
      connection.client_ip,
      connection.client_port,
      connection.remote_ip,
      connection.remote_port,
      connection.service_port,
      connection.domain,
      connection.dns_aliases.join(';'),
      connection.dns_query_type,
      connection.dns_source,
      connection.dns_confidence,
      connection.policy_status,
      connection.policy_source,
      connection.policy_name,
      connection.service,
      connection.state,
      connection.nat,
      connection.bytes_up,
      connection.bytes_dn,
      connection.first_seen,
      connection.last_seen,
      connection.remote_host,
      connection.remote_host_source,
      connection.remote_host_confidence,
      connection.remote_host_observed_at,
      connection.local_host,
      connection.dns_observed_at,
      connection.process_pid || '',
      connection.process_uid || '',
      connection.process_name,
      connection.process_user,
	  connection.record_type,
	  connection.event_label,
	  connection.record_type === 'firewall_event' ? connection.src : '',
	  connection.record_type === 'firewall_event' ? connection.src_port : '',
	  connection.record_type === 'firewall_event' ? connection.dst : '',
	  connection.record_type === 'firewall_event' ? connection.dst_port : '',
	  connection.event_action,
	  connection.event_rule_id,
	  connection.event_rule_name,
	  connection.event_chain,
	  connection.event_reason,
	  connection.event_input_interface,
	  connection.event_output_interface,
	  connection.event_count || '',
    ])
    const csv = [columns, ...rows]
      .map((row) => row.map(csvCell).join(','))
      .join('\n')
    const blob = new Blob([`\uFEFF${csv}`], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `secentral-connections-${scope === 'page' ? 'pagina' : 'completo'}-${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
  }

  function openDetails(connection: Connection) {
    detailsConnection.value = connection
    detailsOpen.value = true
  }

  function closeDetails() {
    detailsOpen.value = false
  }

  function openBlock(connection: Connection) {
    if (!connection.remote_ip) return
    blockConnection.value = { ...connection }
    detailsOpen.value = false
    blockOpen.value = true
  }

  function openBlockFromDetails() {
    if (detailsConnection.value) openBlock(detailsConnection.value)
  }

  function closeBlock() {
    if (!blockBusy.value) blockOpen.value = false
  }

  async function confirmBlock(kind: ConnectionBlockKind) {
    const connection = blockConnection.value
    if (!connection || blockBusy.value) return

    blockBusy.value = true
    activeBlockKind.value = kind
    stopPolling()
    notify('Aplicando o bloqueio. Aguarde a confirmação...', 'info')
    let successMessage = ''

    try {
      if (kind === 'dns') {
        if (
          !connection.domain ||
          connection.dns_source.toLowerCase() === 'ptr'
        ) {
          throw new Error(
            'Esta conexão não possui um domínio DNS confiável para bloqueio.',
          )
        }
        await createDNSBlock(connection.domain)
        await applyDNSBlocklists()
        successMessage = `Domínio ${connection.domain} bloqueado por DNS/RPZ.`
      } else {
        await createFirewallRule(quickBlockRule(connection, kind, mode.value))
        await applyFirewallRules()
        successMessage =
          kind === 'ip'
            ? `IP ${connection.remote_ip} bloqueado em todos os protocolos e portas.`
            : `Fluxo ${connection.protocol.toUpperCase()} ${connection.remote_ip}:${connection.remote_port || '—'} bloqueado.`
      }
    } catch (error) {
      notify(`Erro ao bloquear: ${errorMessage(error)}`, 'warn')
    } finally {
      blockBusy.value = false
      activeBlockKind.value = null
      if (pageActive.value) {
        if (filters.timeRange === 'live' && liveEnabled.value) startPolling()
        else void loadConnections()
      }
    }

    if (successMessage) {
      blockOpen.value = false
      blockConnection.value = null
      notify(successMessage, 'ok')
    }
  }

  function notify(message: string, type: ToastType = 'ok') {
    toastMessage.value = message
    toastType.value = type
    toastVisible.value = true
    if (toastTimer !== undefined) window.clearTimeout(toastTimer)
    toastTimer = window.setTimeout(() => {
      toastVisible.value = false
      toastTimer = undefined
    }, 3000)
  }

  function clientEndpoint(connection: Connection): string {
    return endpoint(connection.client_ip, connection.client_port)
  }

  function remoteEndpoint(connection: Connection): string {
    return endpoint(connection.remote_ip, connection.remote_port)
  }

	function eventSourceEndpoint(connection: Connection): string {
	  return endpoint(connection.src, connection.src_port)
	}

	function eventDestinationEndpoint(connection: Connection): string {
	  return endpoint(connection.dst, connection.dst_port)
	}

  function trafficRate(connection: Connection): number {
    return connection.rate_up_bps + connection.rate_dn_bps
  }

  function stateLabel(connection: Connection): string {
	if (connection.record_type === 'firewall_event') {
	  return connection.event_action.toUpperCase()
	}
    if (connection.protocol.toLowerCase() !== 'tcp' || !connection.state) {
      return '—'
    }
    return connection.state.toUpperCase()
  }

  function goToPage(page: number) {
    if (!Number.isFinite(page)) return
    currentPage.value = Math.min(
      totalPages.value,
      Math.max(1, Math.trunc(page)),
    )
  }

  function goToTopPage(page: number) {
    if (!Number.isFinite(page)) return
    topPage.value = Math.min(
      topPageCount.value,
      Math.max(1, Math.trunc(page)),
    )
  }

  watch(
    () => filters.direction,
    (direction) => {
      if (direction === 'local') filters.showLocal = true
    },
  )

  watch(
    () => filters.timeRange,
    (timeRange) => {
      currentPage.value = 1
      topPage.value = 1
      timelineRequest++
      if (timeRange === 'custom') ensureCustomTimeDefaults()
      if (timeRange === 'live') {
        historicalTopConnections.value = []
        chartLoading.value = false
        chartError.value = ''
        liveEnabled.value = true
        resetLive([])
        if (pageActive.value) startPolling()
      } else {
        stopPolling()
        chartLoading.value = true
        chartError.value = ''
        if (pageActive.value) void loadConnections()
      }
    },
  )

  watch(
    () => [
      filters.search,
	  filters.source,
      filters.proto,
      filters.direction,
      filters.state,
      filters.client,
      filters.remotePort,
      filters.domainOnly,
      filters.showLocal,
    ],
    () => {
      currentPage.value = 1
      topPage.value = 1
      if (isLiveRange.value) {
        resetLive(filteredConnections.value)
      } else if (pageActive.value) {
        timelineRequest++
        scheduleTimelineReload()
      }
    },
  )

  watch(filteredConnections, (connections) => {
    if (isLiveRange.value) setLiveConnections(connections)
  })

  watch(
    () => [filters.sort, filters.limit],
    () => {
      currentPage.value = 1
    },
  )

  watch(totalPages, (pages) => {
    if (currentPage.value > pages) currentPage.value = pages
  })

  watch(topPageCount, (pages) => {
    if (topPage.value > pages) topPage.value = pages
  })

  onMounted(() => {
    if (pageRoot.value) {
      activeObserver = new MutationObserver(syncPageActivity)
      activeObserver.observe(pageRoot.value, {
        attributes: true,
        attributeFilter: ['class'],
      })
    }
    syncPageActivity()
  })

  onBeforeUnmount(() => {
    stopPolling()
    timelineRequest++
    if (timelineReloadTimer !== undefined) {
      window.clearTimeout(timelineReloadTimer)
    }
    activeObserver?.disconnect()
    if (toastTimer !== undefined) window.clearTimeout(toastTimer)
  })

  return {
    pageRoot,
    protocolCanvas,
    directionCanvas,
    serviceCanvas,
    protocolLegend,
    directionLegend,
    serviceLegend,
    protocolHasData,
    directionHasData,
    serviceHasData,
    serviceTotal,
    tcpStateSummary,
    tcpStateDetail,
    toggleLineSeries,
    toggleServiceSeries,
    chartLoading,
    chartError,
    chartPeriodLabel,
    chartStatusLabel,
    chartEmptyMessage,
    serviceEmptyMessage,
    loading,
    filters,
    mode,
    liveEnabled,
    loadError,
    visibleConnections,
    filteredConnections,
    currentPage,
    totalPages,
    connectionPageLinks,
    topPage,
    topPageCount,
    topPageNumbers,
    visibleTopConnections,
    topHasData,
    localConnectionCount,
    hiddenLocalCount,
    stats,
    totalLabel,
    countLabel,
    emptyMessage,
    modePill,
    modeTitle,
    modeDescription,
    clientHeader,
    clientFilterLabel,
    dnsStatus,
    dnsNote,
    showAccountingWarning,
    showFirewallEventWarning,
    firewallEventStatus,
    captureSignals,
    captureUpdatedLabel,
    captureWarning,
    filterPills,
    detailsOpen,
    detailsConnection,
    detailsSubtitle,
    detailsSections,
    blockOpen,
    blockBusy,
    activeBlockKind,
    reliableBlockDomain,
    blockSubtitle,
    toastVisible,
    toastMessage,
    toastType,
    toggleLive,
    toggleLocalConnections,
    toggleDomainOnly,
    goToPage,
    goToTopPage,
    applyFilters,
    clearFilters,
    clearFilter,
    onCustomTimeChange,
    exportConnections,
    openDetails,
    closeDetails,
    openBlock,
    openBlockFromDetails,
    closeBlock,
    confirmBlock,
    loadConnections,
    clientEndpoint,
    remoteEndpoint,
    eventSourceEndpoint,
    eventDestinationEndpoint,
    trafficRate,
    stateLabel,
    directionPresentation,
    dnsSourceLabel,
    hostSourceLabel,
    policyTooltip,
    stateClass,
    formatBytes,
    formatDateTime,
    formatDuration,
    formatRate,
    // NFLOG
    nflogVisible,
    nflogSearch,
    nflogProto,
    nflogAction,
    filteredNflogEvents,
    nflogCount,
    scanSuspects,
    isScanSuspect,
    toggleNflogVisible,
    clearNflogFilters,
    // Interactive shortcuts & helpers
    filterByTopTarget,
    copyText,
    trafficPercent,
  }
}
