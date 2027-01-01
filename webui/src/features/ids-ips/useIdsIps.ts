import {
  computed,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
  watch,
} from 'vue'

import { csvCell } from '@/shared/utils/csv'
import { useTransientToast } from '@/shared/ui/useTransientToast'
import {
  fetchIdsAlerts,
  fetchIdsOverview,
  saveIdsConfig,
  startIdsService,
  stopIdsService,
  toggleIdsSource,
  updateIdsSources,
} from './idsIps.api'
import type {
  IdsAlert,
  IdsAlertPage,
  IdsAlertTimeRange,
  IdsConfig,
  IdsOverview,
  IdsTab,
} from './types'

const emptyOverview = (): IdsOverview => ({
  config: {
    mode: 'ids', profile: 'essential', interface: '',
    home_networks: [], max_pending: 1024, autostart: false,
  },
  runtime: {
    installed: false, nfq_supported: false, service_status: 'unknown', config_valid: false,
    rule_count: 0, blocking_rule_count: 0, alert_count: 0, blocked_count: 0, alerts_today: 0,
    alerts: [], operating_mode: 'host', interfaces: [], observed_at: '',
  },
  sources: [], warnings: [], runtime_available: false,
})

const emptyAlertPage = (): IdsAlertPage => ({
  since: '', until: '', total: 0, period_total: 0, period_blocked: 0,
  period_alerted: 0, limit: 10, offset: 0, alerts: [], files_read: 0,
})

function downloadFile(contents: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([contents], { type }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
}

export function useIdsIps() {
  const overview = ref<IdsOverview>(emptyOverview())
  const config = reactive<IdsConfig>({ ...emptyOverview().config })
  const activeTab = ref<IdsTab>('overview')
  const loading = ref(false)
  const loaded = ref(false)
  const loadError = ref('')
  const busy = ref('')
  const formError = ref('')
  const homeNetworksText = ref('')
  const alertSearch = ref('')
  const alertSeverity = ref('all')
  const alertAction = ref('all')
  const alertPage = ref(1)
  const alertLimit = ref(10)
  const alertTimeRange = ref<IdsAlertTimeRange>('1440')
  const alertCustomFrom = ref('')
  const alertCustomTo = ref('')
  const alertHistory = ref<IdsAlertPage>(emptyAlertPage())
  const latestAlerts = ref<IdsAlert[]>([])
  const alertsLoading = ref(false)
  const alertsLoaded = ref(false)
  const alertsError = ref('')
  const { toastVisible, toastMessage, toastTone, showToast } = useTransientToast(4000)
  let pollTimer: number | undefined
  let searchTimer: number | undefined
  let alertsRequest = 0

  const running = computed(() => overview.value.runtime.service_status === 'active')
  const serviceLabel = computed(() => ({
    active: 'Ativo', inactive: 'Parado', failed: 'Falha', unknown: 'Indisponível',
  } as Record<string, string>)[overview.value.runtime.service_status] || overview.value.runtime.service_status)
  const servicePillClass = computed(() => running.value
    ? 'pill pill-ok'
    : overview.value.runtime.service_status === 'failed' ? 'pill pill-err' : 'pill pill-gray')
  const enabledSources = computed(() => overview.value.sources.filter((source) => source.enabled))
  const blockedRecent = computed(() => alertHistory.value.period_blocked)
  const modeContext = computed(() => {
    if (overview.value.runtime.operating_mode === 'gateway') {
      return config.mode === 'ips'
        ? 'Gateway · tráfego encaminhado e serviços locais passam pela NFQUEUE.'
        : 'Gateway · inspeção passiva da interface selecionada, sem bloquear pacotes.'
    }
    return config.mode === 'ips'
      ? 'Host · entrada e saída locais passam pela NFQUEUE com bypass de segurança.'
      : 'Host · captura passiva da interface local, sem alterar o fluxo dos pacotes.'
  })
  const operationLabel = computed(() => {
    if (!busy.value) return ''
    if (busy.value === 'save') return 'Validando e aplicando configuração'
    if (busy.value === 'start') return 'Iniciando mecanismo de proteção'
    if (busy.value === 'stop') return 'Removendo filas e parando o serviço'
    if (busy.value === 'update-rules') return 'Baixando, validando e aplicando regras'
    if (busy.value.startsWith('source:')) return 'Salvando seleção de fonte'
    return 'Processando alteração'
  })
  const filteredAlerts = computed(() => alertHistory.value.alerts)
  const visibleAlerts = computed(() => alertHistory.value.alerts)
  const alertPages = computed(() => Math.max(1, Math.ceil(alertHistory.value.total / alertLimit.value)))
  const alertPeriodLabel = computed(() => ({
    '15': 'Últimos 15 minutos', '60': 'Última 1 hora', '360': 'Últimas 6 horas',
    '1440': 'Últimas 24 horas', '10080': 'Últimos 7 dias', custom: 'Período personalizado',
  } as Record<IdsAlertTimeRange, string>)[alertTimeRange.value])
  const alertPageRange = computed(() => {
    if (!alertHistory.value.total) return '0 eventos'
    const start = alertHistory.value.offset + 1
    const end = Math.min(alertHistory.value.offset + alertHistory.value.alerts.length, alertHistory.value.total)
    return `${start}–${end} de ${alertHistory.value.total}`
  })

  async function loadOverview(refreshOnly = false, force = false) {
    if (loading.value || (!force && busy.value)) return
    loading.value = true
    if (!loaded.value) loadError.value = ''
    try {
      const data = await fetchIdsOverview()
      overview.value = data
      if (!refreshOnly) {
        Object.assign(config, data.config)
        homeNetworksText.value = data.config.home_networks.join('\n')
      }
      loaded.value = true
      loadError.value = ''
    } catch (error) {
      // Do not display a stale service state as if it had just been measured.
      overview.value = emptyOverview()
      loadError.value = error instanceof Error ? error.message : 'Falha ao ler o Suricata.'
    } finally {
      loading.value = false
    }
  }

  function toLocalDateTimeInput(date: Date): string {
    const offset = date.getTimezoneOffset() * 60_000
    return new Date(date.getTime() - offset).toISOString().slice(0, 19)
  }

  function ensureAlertCustomDefaults() {
    if (alertCustomFrom.value && alertCustomTo.value) return
    const end = new Date()
    const start = new Date(end.getTime() - 60 * 60 * 1000)
    alertCustomFrom.value = toLocalDateTimeInput(start)
    alertCustomTo.value = toLocalDateTimeInput(end)
  }

  async function loadAlerts() {
    if (alertTimeRange.value === 'custom' && (!alertCustomFrom.value || !alertCustomTo.value)) return
    const request = ++alertsRequest
    alertsLoading.value = true
    alertsError.value = ''
    const baseQuery = {
      timeRange: alertTimeRange.value,
      customFrom: alertCustomFrom.value,
      customTo: alertCustomTo.value,
    }
    try {
      const [page, recent] = await Promise.all([
        fetchIdsAlerts({
          ...baseQuery, page: alertPage.value, limit: alertLimit.value,
          severity: alertSeverity.value, action: alertAction.value,
          search: alertSearch.value,
        }),
        fetchIdsAlerts({ ...baseQuery, page: 1, limit: 5 }),
      ])
      if (request !== alertsRequest) return
      alertHistory.value = page
      latestAlerts.value = recent.alerts
      alertsLoaded.value = true
      const pages = Math.max(1, Math.ceil(page.total / alertLimit.value))
      if (alertPage.value > pages) alertPage.value = pages
    } catch (error) {
      if (request !== alertsRequest) return
      // Alerts are security evidence. A failed refresh must not leave a prior
      // response visible without a trustworthy collection timestamp.
      alertHistory.value = emptyAlertPage()
      latestAlerts.value = []
      alertsError.value = error instanceof Error ? error.message : 'Falha ao consultar o histórico EVE.'
    } finally {
      if (request === alertsRequest) alertsLoading.value = false
    }
  }

  function setAlertTimeRange(value: IdsAlertTimeRange) {
    if (value === 'custom') ensureAlertCustomDefaults()
    alertTimeRange.value = value
  }

  function setAlertCustomFrom(value: string) {
    alertCustomFrom.value = value
  }

  function setAlertCustomTo(value: string) {
    alertCustomTo.value = value
  }

  function reloadAlertsFromFirstPage() {
    if (alertPage.value !== 1) {
      alertPage.value = 1
      return
    }
    void loadAlerts()
  }

  function normalizedConfig(): IdsConfig {
    return {
      ...config,
      interface: config.interface.trim(),
      max_pending: Number(config.max_pending),
      home_networks: homeNetworksText.value
        .split(/[\n,;]+/)
        .map((network) => network.trim())
        .filter(Boolean),
    }
  }

  async function saveConfiguration() {
    if (busy.value) return
    busy.value = 'save'
    formError.value = ''
    try {
      await saveIdsConfig(normalizedConfig())
      await loadOverview(false, true)
      showToast('Configuração validada pelo Suricata e aplicada.', 'ok')
    } catch (error) {
      formError.value = error instanceof Error ? error.message : 'Falha ao salvar a configuração.'
      showToast(formError.value, 'warn')
    } finally {
      busy.value = ''
    }
  }

  async function startSuricata() {
    if (busy.value || running.value) return
    busy.value = 'start'
    try {
      await startIdsService()
      await loadOverview(true, true)
      showToast(config.mode === 'ips'
        ? 'Suricata iniciado; NFQUEUE sincronizada com o nftables.'
        : 'Suricata iniciado em inspeção passiva IDS.', 'ok')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Falha ao iniciar o Suricata.', 'warn')
    } finally {
      busy.value = ''
    }
  }

  async function stopSuricata() {
    if (busy.value || !running.value) return
    busy.value = 'stop'
    try {
      await stopIdsService()
      await loadOverview(true, true)
      showToast('Suricata parado; filas IPS removidas do nftables.', 'ok')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Falha ao parar o Suricata.', 'warn')
    } finally {
      busy.value = ''
    }
  }

  async function toggleSource(id: string, enabled: boolean) {
    if (busy.value) return
    busy.value = `source:${id}`
    try {
      await toggleIdsSource(id, enabled)
      config.profile = 'custom'
      await loadOverview(true, true)
      showToast('Seleção alterada. Atualize as regras para efetivar a mudança.', 'info')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Falha ao alterar a fonte.', 'warn')
    } finally {
      busy.value = ''
    }
  }

  async function updateSources() {
    if (busy.value) return
    busy.value = 'update-rules'
    try {
      const result = await updateIdsSources()
      await loadOverview(true, true)
      const blocking = result.blocking_rule_count.toLocaleString('pt-BR')
      const actionSummary = config.mode === 'ips'
        ? `${blocking} bloqueantes`
        : `${blocking} drop/reject preservadas, sem bloqueio no IDS`
      if (result.warnings?.length) {
        showToast(`${result.rule_count.toLocaleString('pt-BR')} regras instaladas (${actionSummary}). O catálogo online não pôde ser renovado; foi usado o índice local seguro.`, 'info')
      } else {
        showToast(`${result.rule_count.toLocaleString('pt-BR')} regras instaladas e validadas; ${actionSummary}.`, 'ok')
      }
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Falha ao atualizar regras.', 'warn')
    } finally {
      busy.value = ''
    }
  }

  function selectTab(tab: IdsTab) {
    activeTab.value = tab
  }

  function exportAlerts() {
    const rows = filteredAlerts.value.map((alert) => [
      alert.timestamp, alert.severity, alert.action, alert.signature_id,
      alert.signature, alert.category, alert.source_ip, alert.source_port || '',
      alert.dest_ip, alert.dest_port || '', alert.protocol, alert.app_protocol || '',
    ].map(csvCell).join(','))
    downloadFile([
      'Data,Severidade,Ação,SID,Assinatura,Categoria,Origem,Porta origem,Destino,Porta destino,Protocolo,Aplicação',
      ...rows,
    ].join('\n'), 'suricata-alertas.csv', 'text/csv;charset=utf-8')
    showToast('Página atual dos alertas exportada em CSV.', 'ok')
  }

  watch([alertSeverity, alertAction, alertLimit, alertTimeRange], () => {
    reloadAlertsFromFirstPage()
  })
  watch([alertCustomFrom, alertCustomTo], () => {
    if (alertTimeRange.value !== 'custom' || !alertCustomFrom.value || !alertCustomTo.value) return
    reloadAlertsFromFirstPage()
  })
  watch(alertPage, () => {
    void loadAlerts()
  })
  watch(alertSearch, () => {
    if (searchTimer) window.clearTimeout(searchTimer)
    searchTimer = window.setTimeout(() => {
      reloadAlertsFromFirstPage()
    }, 300)
  })

  onMounted(() => {
    void loadOverview(false)
    void loadAlerts()
    pollTimer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void loadOverview(true)
        void loadAlerts()
      }
    }, 15_000)
  })

  onBeforeUnmount(() => {
    if (pollTimer) window.clearInterval(pollTimer)
    if (searchTimer) window.clearTimeout(searchTimer)
  })

  return {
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
  }
}

export function severityBand(severity: number): 'high' | 'medium' | 'low' {
  if (severity <= 1) return 'high'
  if (severity === 2) return 'medium'
  return 'low'
}

export function severityLabel(severity: number): string {
  return ({ 1: 'Alta', 2: 'Média', 3: 'Baixa' } as Record<number, string>)[severity] || `Nível ${severity}`
}

export function formatAlertEndpoint(ip: string, port?: number): string {
  if (!ip) return '—'
  if (!port) return ip
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
}

export function formatAlertTime(value: string): string {
  if (!value) return '—'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return value
  return parsed.toLocaleString('pt-BR')
}

export function timeAgo(value?: string): string {
  if (!value) return 'Nunca atualizada'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return value
  const seconds = Math.max(0, Math.floor((Date.now() - parsed.getTime()) / 1000))
  if (seconds < 60) return 'agora'
  if (seconds < 3600) return `há ${Math.floor(seconds / 60)} min`
  if (seconds < 86400) return `há ${Math.floor(seconds / 3600)} h`
  return `há ${Math.floor(seconds / 86400)} d`
}
