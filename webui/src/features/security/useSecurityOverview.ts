import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { useShellRuntimeState } from '@/app/useShellRuntime'
import { fetchDnsStats, fetchDnsStatus } from '@/features/dns/dns.api'
import type { DnsStats } from '@/features/dns/types'
import { fetchFirewallStatus } from '@/features/firewall/firewall.api'
import type { FirewallRuntimeStatus } from '@/features/firewall/types'
import { fetchIdsOverview } from '@/features/ids-ips/idsIps.api'
import type { IdsOverview } from '@/features/ids-ips/types'
import { fetchTetragonOverview } from '@/features/tetragon/tetragon.api'
import type { TetragonOverview } from '@/features/tetragon/types'
import type { SecuritySourceId, SecuritySourceSummary, SecurityTone } from './types'
import { fetchChkrootkitOverview } from './chkrootkit.api'
import { fetchSecurityFindings } from './security-findings.api'
import type { SecurityFinding } from './security-findings.types'
import type { ChkrootkitOverview } from './chkrootkit.types'
import { fetchLynisOverview } from './lynis.api'
import type { LynisOverview } from './lynis.types'

const emptyDnsStats = (): DnsStats => ({
  available: false,
  queriesTotal: 0,
  cacheHits: 0,
  cacheMisses: 0,
  hitRatePct: 0,
  queriesBlocked: 0,
  queriesAllowed: 0,
  policyDomains: 0,
})

function serviceStatusLabel(status: string): string {
  return ({
    active: 'Ativo',
    inactive: 'Parado',
    failed: 'Falha',
    not_installed: 'Não instalado',
    unknown: 'Indisponível',
  } as Record<string, string>)[status] || status || 'Indisponível'
}

function serviceTone(status: string, installed = true): SecurityTone {
  if (!installed || status === 'not_installed' || status === 'unknown') return 'muted'
  if (status === 'active') return 'ok'
  if (status === 'failed') return 'danger'
  return 'warn'
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Falha ao consultar a fonte.'
}

export function useSecurityOverview() {
  const shell = useShellRuntimeState()
  const tetragon = ref<TetragonOverview | null>(null)
  const ids = ref<IdsOverview | null>(null)
  const lynis = ref<LynisOverview | null>(null)
  const chkrootkit = ref<ChkrootkitOverview | null>(null)
  const firewall = ref<FirewallRuntimeStatus | null>(null)
  const dnsStatus = ref('unknown')
  const dnsStats = ref<DnsStats>(emptyDnsStats())
  const errors = ref<Record<string, string>>({})
  const recentFindings = ref<SecurityFinding[]>([])
  const recentFindingsLoading = ref(true)
  const recentFindingsError = ref('')
  const sourceLoading = ref<Record<SecuritySourceId, boolean>>({
    tetragon: true,
    lynis: true,
    chkrootkit: true,
    suricata: true,
    firewall: true,
    dns: true,
  })
  const loading = ref(false)
  const refreshedAt = ref('')
  let refreshTimer: number | undefined

  function setSourceLoading(source: SecuritySourceId, value: boolean) {
    sourceLoading.value = { ...sourceLoading.value, [source]: value }
  }

  function setSourceError(source: SecuritySourceId, value?: string) {
    const next = { ...errors.value }
    if (value) next[source] = value
    else delete next[source]
    errors.value = next
  }

  async function settleSource<T>(
    source: SecuritySourceId,
    request: () => Promise<T>,
    onSuccess: (value: T) => void,
    onFailure: () => void,
  ) {
    setSourceLoading(source, true)
    try {
      const value = await request()
      onSuccess(value)
      setSourceError(source)
    } catch (error) {
      onFailure()
      setSourceError(source, errorMessage(error))
    } finally {
      setSourceLoading(source, false)
    }
  }

  async function refresh() {
    if (loading.value) return
    loading.value = true

    recentFindingsLoading.value = true
    recentFindingsError.value = ''
    const recentFindingsTask = fetchSecurityFindings({
      source: 'all',
      class: 'all',
      severity: 'all',
      status: 'all',
      search: '',
      hours: 24,
    }, 8).then((page) => {
      recentFindings.value = page.findings
      if (page.source_errors && Object.keys(page.source_errors).length) {
        recentFindingsError.value = 'Algumas fontes de achados responderam parcialmente.'
      }
    }).catch((error) => {
      recentFindings.value = []
      recentFindingsError.value = errorMessage(error)
    }).finally(() => {
      recentFindingsLoading.value = false
    })

    const tasks = [
      settleSource('tetragon', fetchTetragonOverview, (value) => { tetragon.value = value }, () => { tetragon.value = null }),
      settleSource('lynis', fetchLynisOverview, (value) => { lynis.value = value }, () => { lynis.value = null }),
      settleSource('chkrootkit', fetchChkrootkitOverview, (value) => { chkrootkit.value = value }, () => { chkrootkit.value = null }),
      settleSource('suricata', fetchIdsOverview, (value) => { ids.value = value }, () => { ids.value = null }),
      settleSource('firewall', fetchFirewallStatus, (value) => { firewall.value = value }, () => { firewall.value = null }),
      settleSource('dns', async () => {
        const [statusResult, statsResult] = await Promise.allSettled([fetchDnsStatus(), fetchDnsStats()])
        if (statusResult.status === 'fulfilled') dnsStatus.value = statusResult.value
        else dnsStatus.value = 'unknown'
        if (statsResult.status === 'fulfilled') dnsStats.value = statsResult.value
        else dnsStats.value = emptyDnsStats()
        if (statusResult.status === 'rejected') throw statusResult.reason
        if (statsResult.status === 'rejected') throw statsResult.reason
        return true
      }, () => undefined, () => {
        if (dnsStatus.value === 'unknown') dnsStats.value = emptyDnsStats()
      }),
    ]

    // Cada fonte atualiza seu próprio cartão assim que responde. A visão geral não
    // fica visualmente bloqueada pelo maior timeout de outra integração.
    await Promise.all([...tasks, recentFindingsTask])
    refreshedAt.value = new Date().toISOString()
    loading.value = false
  }

  const mode = computed<'host' | 'gateway' | 'unknown'>(() => {
    if (shell.metricsReady.value) return shell.metrics.value.mode === 'gateway' ? 'gateway' : 'host'
    if (firewall.value?.mode === 'gateway') return 'gateway'
    if (ids.value?.runtime.operating_mode === 'gateway') return 'gateway'
    if (tetragon.value?.runtime.operating_mode === 'gateway') return 'gateway'
    if (lynis.value?.runtime.operating_mode === 'gateway') return 'gateway'
    if (chkrootkit.value?.runtime.operating_mode === 'gateway') return 'gateway'
    return 'unknown'
  })

  const modeLabel = computed(() => mode.value === 'gateway' ? 'Gateway' : mode.value === 'host' ? 'Host' : '—')
  const scopeSummary = computed(() => mode.value === 'gateway'
    ? 'Tetragon, Lynis e chkrootkit observam o appliance Linux. Suricata, nftables e DNS representam a proteção da rede encaminhada e dos serviços locais.'
    : mode.value === 'host'
      ? 'Tetragon, Lynis, chkrootkit, Suricata, nftables e DNS representam a proteção e a postura desta máquina Linux.'
      : 'O backend ainda não confirmou se esta instalação opera em modo Host ou Gateway.')

  const sources = computed<SecuritySourceSummary[]>(() => {
    const tetra = tetragon.value
    const tetraFailures = tetra?.compatibility.filter((item) => item.status === 'fail').length || 0
    const tetraWarnings = tetra?.compatibility.filter((item) => item.status === 'warning').length || 0
    const tetraStatus = tetra?.runtime.service_status || 'unknown'
    const tetraInstalled = Boolean(tetra?.runtime.installed)

    const lynisState = lynis.value
    const lynisInstalled = Boolean(lynisState?.runtime.installed)
    const lynisReady = Boolean(lynisState?.runtime.ready)
    const lynisScheduleSafe = Boolean(lynisState?.runtime.schedule_safe)
    const lynisActive = lynisState?.active
    const lynisLast = lynisState?.latest

    const chkrootkitState = chkrootkit.value
    const chkrootkitInstalled = Boolean(chkrootkitState?.runtime.installed)
    const chkrootkitScheduleSafe = Boolean(chkrootkitState?.runtime.schedule_safe)
    const chkrootkitLast = chkrootkitState?.latest

    const suricata = ids.value
    const suricataStatus = suricata?.runtime.service_status || 'unknown'
    const suricataInstalled = Boolean(suricata?.runtime.installed)

    const fw = firewall.value
    const firewallTone: SecurityTone = !fw
      ? 'muted'
      : fw.status === 'safe_mode'
        ? 'warn'
        : fw.status === 'active' && fw.synchronized
          ? 'ok'
          : fw.status === 'active'
            ? 'warn'
            : fw.status === 'inactive'
              ? 'danger'
              : 'muted'

    const dnsTone = serviceTone(dnsStatus.value)

    return [
      {
        id: 'tetragon',
        label: 'Tetragon',
        layer: 'Runtime local · eBPF',
        status: errors.value.tetragon ? 'Indisponível' : serviceStatusLabel(tetraStatus),
        tone: errors.value.tetragon ? 'muted' : serviceTone(tetraStatus, tetraInstalled),
        detail: errors.value.tetragon
          ? errors.value.tetragon
          : !tetraInstalled
            ? 'Componente opcional ainda não instalado neste host.'
            : `${tetraFailures} bloqueador(es) e ${tetraWarnings} aviso(s) de compatibilidade.`,
        primaryMetric: tetra?.runtime.event_log_ready ? 'Log de eventos pronto' : 'Log de eventos indisponível',
        secondaryMetric: tetra?.runtime.socket_available ? 'Socket local disponível' : 'Socket local indisponível',
        available: !sourceLoading.value.tetragon && !errors.value.tetragon,
      },
      {
        id: 'lynis',
        label: 'Lynis',
        layer: 'Postura local · Hardening',
        status: errors.value.lynis ? 'Indisponível' : !lynisInstalled ? 'Não instalado' : lynisActive ? 'Auditando' : !lynisScheduleSafe ? 'Revisar agendamento' : !lynisReady ? 'Revisar runtime' : lynisLast?.status === 'failed' ? 'Última falhou' : lynisLast ? 'Auditado' : 'Pronto',
        tone: errors.value.lynis ? 'muted' : !lynisInstalled ? 'muted' : lynisActive ? 'ok' : !lynisReady ? 'warn' : lynisLast?.status === 'failed' ? 'danger' : lynisLast?.warning_count ? 'warn' : lynisLast ? 'ok' : 'warn',
        detail: errors.value.lynis
          ? errors.value.lynis
          : !lynisInstalled
            ? 'Auditor local ainda não instalado por pacote confiável.'
            : lynisActive
              ? `Auditoria #${lynisActive.id} em execução; o resultado será persistido após normalização.`
              : lynisState?.runtime.issue_message
                ? lynisState.runtime.issue_message
                : lynisLast?.status === 'failed'
                  ? (lynisLast.error_message || 'A última auditoria falhou antes de produzir um resultado normalizado.')
            : lynisLast
              ? `Última auditoria: ${lynisLast.warning_count} warning(s) e ${lynisLast.suggestion_count} sugestão(ões).`
              : 'Lynis disponível; execute a primeira auditoria sob demanda.',
        primaryMetric: lynisActive ? 'Auditoria em andamento' : lynisLast?.hardening_index !== undefined && lynisLast.hardening_index >= 0 ? `Hardening ${lynisLast.hardening_index}` : 'Sem índice registrado',
        secondaryMetric: lynisInstalled
          ? lynisScheduleSafe ? 'agendamento externo bloqueado' : `timer: ${lynisState?.runtime.timer_status || 'desconhecido'}`
          : 'Auditor local ausente',
        available: !sourceLoading.value.lynis && !errors.value.lynis,
      },
      {
        id: 'chkrootkit',
        label: 'chkrootkit',
        layer: 'Integridade local · Rootkits',
        status: errors.value.chkrootkit ? 'Indisponível' : !chkrootkitInstalled ? 'Não instalado' : !chkrootkitScheduleSafe ? 'Revisar agendamento' : chkrootkitLast ? 'Verificado' : 'Pronto',
        tone: errors.value.chkrootkit ? 'muted' : !chkrootkitInstalled ? 'muted' : !chkrootkitScheduleSafe ? 'warn' : chkrootkitLast?.signal_count ? 'warn' : chkrootkitLast ? 'ok' : 'warn',
        detail: errors.value.chkrootkit
          ? errors.value.chkrootkit
          : !chkrootkitInstalled
            ? 'Scanner local ainda não instalado por pacote confiável.'
            : chkrootkitLast
              ? `Última varredura: ${chkrootkitLast.signal_count} sinal(is) para revisão e ${chkrootkitLast.incomplete_count} teste(s) incompleto(s).`
              : 'chkrootkit disponível; execute a primeira varredura sob demanda.',
        primaryMetric: chkrootkitLast ? `${chkrootkitLast.signal_count} sinal(is) para revisão` : 'Sem varredura registrada',
        secondaryMetric: chkrootkitInstalled
          ? chkrootkitScheduleSafe ? 'agendamento externo bloqueado' : `timer: ${chkrootkitState?.runtime.timer_status || 'desconhecido'}`
          : 'Scanner local ausente',
        available: !sourceLoading.value.chkrootkit && !errors.value.chkrootkit,
      },
      {
        id: 'suricata',
        label: 'Suricata',
        layer: 'IDS / IPS · Rede',
        status: errors.value.suricata ? 'Indisponível' : serviceStatusLabel(suricataStatus),
        tone: errors.value.suricata ? 'muted' : serviceTone(suricataStatus, suricataInstalled),
        detail: errors.value.suricata
          ? errors.value.suricata
          : !suricataInstalled
            ? 'Suricata não foi detectado neste sistema.'
            : `${suricata?.config.mode.toUpperCase() || 'IDS'} · ${suricata?.runtime.rule_count.toLocaleString('pt-BR') || '0'} regra(s) carregada(s).`,
        primaryMetric: `${suricata?.runtime.alerts_today.toLocaleString('pt-BR') || '0'} alerta(s) hoje`,
        secondaryMetric: `${suricata?.runtime.blocked_count.toLocaleString('pt-BR') || '0'} bloqueio(s) observado(s)`,
        available: !sourceLoading.value.suricata && !errors.value.suricata,
      },
      {
        id: 'firewall',
        label: 'nftables',
        layer: 'Enforcement · Firewall',
        status: errors.value.firewall
          ? 'Indisponível'
          : fw?.status === 'safe_mode'
            ? 'Modo seguro'
            : fw?.status === 'active'
              ? 'Ativo'
              : fw?.status === 'inactive'
                ? 'Parado'
                : 'Indisponível',
        tone: errors.value.firewall ? 'muted' : firewallTone,
        detail: errors.value.firewall
          ? errors.value.firewall
          : fw?.status === 'safe_mode'
            ? 'Políticas normais estão suspensas pelo mecanismo de recuperação.'
            : fw?.synchronized
              ? 'Política desejada e aplicada estão sincronizadas.'
              : 'A sincronização da política ainda não foi confirmada.',
        primaryMetric: `${fw?.enabled_rules.toLocaleString('pt-BR') || '0'} regra(s) habilitada(s)`,
        secondaryMetric: `${fw?.applied_policies.toLocaleString('pt-BR') || '0'} política(s) aplicada(s)`,
        available: !sourceLoading.value.firewall && !errors.value.firewall,
      },
      {
        id: 'dns',
        label: 'Unbound',
        layer: 'DNS · Política e resolução',
        status: errors.value.dns ? 'Indisponível' : serviceStatusLabel(dnsStatus.value),
        tone: errors.value.dns ? 'muted' : dnsTone,
        detail: errors.value.dns
          ? errors.value.dns
          : dnsStats.value.available
            ? 'Métricas DNS confirmadas pelo backend.'
            : 'Serviço consultado; métricas detalhadas ainda indisponíveis.',
        primaryMetric: `${dnsStats.value.queriesBlocked.toLocaleString('pt-BR')} consulta(s) bloqueada(s)`,
        secondaryMetric: `${dnsStats.value.policyDomains.toLocaleString('pt-BR')} domínio(s) em política`,
        available: !sourceLoading.value.dns && !errors.value.dns,
      },
    ]
  })

  const confirmedSourceCount = computed(() => sources.value.filter((source) => source.available).length)
  const attentionSourceCount = computed(() => sources.value.filter((source) => source.tone === 'warn' || source.tone === 'danger').length)
  const lastRefreshLabel = computed(() => {
    if (!refreshedAt.value) return 'Ainda não atualizado'
    const timestamp = new Date(refreshedAt.value)
    return Number.isNaN(timestamp.getTime())
      ? 'Horário indisponível'
      : new Intl.DateTimeFormat('pt-BR', { timeStyle: 'medium' }).format(timestamp)
  })

  onMounted(() => {
    void refresh()
    refreshTimer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void refresh()
    }, 30_000)
  })
  onBeforeUnmount(() => {
    if (refreshTimer !== undefined) window.clearInterval(refreshTimer)
  })

  return {
    loading,
    sourceLoading,
    errors,
    recentFindings,
    recentFindingsLoading,
    recentFindingsError,
    sources,
    mode,
    modeLabel,
    scopeSummary,
    confirmedSourceCount,
    attentionSourceCount,
    lastRefreshLabel,
    refresh,
  }
}
