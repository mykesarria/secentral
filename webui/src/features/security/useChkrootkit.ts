import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useTransientToast } from '@/shared/ui/useTransientToast'
import { useSecuritySession } from './useSecuritySession'
import { fetchChkrootkitHistory, fetchChkrootkitOverview, fetchChkrootkitRun, startChkrootkitScan } from './chkrootkit.api'
import type { ChkrootkitFindingKind, ChkrootkitOverview, ChkrootkitRun, ChkrootkitScanSummary } from './chkrootkit.types'

const emptyOverview = (): ChkrootkitOverview => ({
  runtime: {
    installed: false,
    ready: false,
    timer_status: 'not-found',
    timer_enabled: false,
    timer_masked: false,
    service_status: 'not-found',
    service_masked: false,
    service_active: false,
    daily_status: 'unknown',
    daily_enabled: true,
    schedule_safe: false,
    scan_running: false,
    operating_mode: 'host',
    observed_at: '',
  },
  scan_state: 'idle',
})

export function useChkrootkit() {
  const overview = ref<ChkrootkitOverview>(emptyOverview())
  const history = ref<ChkrootkitScanSummary[]>([])
  const selectedRun = ref<ChkrootkitRun | null>(null)
  const overviewLoading = ref(false)
  const historyLoading = ref(false)
  const selectedLoading = ref(false)
  const scanStarting = ref(false)
  const runtimeError = ref('')
  const historyError = ref('')
  const { toastVisible, toastMessage, toastTone, showToast } = useTransientToast(6_000)
  const session = useSecuritySession()
  let pollTimer: number | undefined
  let pollRunID = 0

  const findings = computed(() => selectedRun.value?.findings || [])
  const signals = computed(() => findings.value.filter((item) => !['not_tested', 'not_found'].includes(item.kind)))
  const incomplete = computed(() => findings.value.filter((item) => ['not_tested', 'not_found'].includes(item.kind)))
  const selectedSummary = computed(() => selectedRun.value?.summary || overview.value.active || overview.value.latest)
  const otherCount = computed(() => {
    const summary = selectedSummary.value
    if (!summary) return 0
    return Math.max(0, summary.tests_checked - summary.clean_count - summary.signal_count - summary.incomplete_count)
  })
  const scanBusy = computed(() => scanStarting.value || overview.value.scan_state === 'running')
  const scanAllowed = computed(() => session.canScan.value && overview.value.runtime.ready && !scanBusy.value)
  const installedLabel = computed(() => {
    const runtime = overview.value.runtime
    if (!runtime.installed) return 'Não instalado'
    if (runtime.ready) return 'Pronto para varredura'
    if (runtime.issue_code === 'runtime_dependency') return 'Dependência ausente'
    if (runtime.issue_code === 'runtime_integrity') return 'Integridade inválida'
    if (runtime.scan_running) return 'Varredura em execução'
    if (!runtime.schedule_safe) return 'Agendamento externo ativo'
    return 'Revisar instalação'
  })
  const stateLabel = computed(() => ({
    idle: 'Nunca executado',
    running: 'Executando',
    completed: 'Concluído',
    failed: 'Falhou',
  })[overview.value.scan_state])

  async function loadOverview() {
    if (overviewLoading.value) return
    overviewLoading.value = true
    try {
      overview.value = await fetchChkrootkitOverview()
      runtimeError.value = ''
    } catch (reason) {
      runtimeError.value = reason instanceof Error ? reason.message : 'Falha ao carregar o estado do chkrootkit.'
    } finally {
      overviewLoading.value = false
    }
  }

  async function loadHistory() {
    if (historyLoading.value) return
    historyLoading.value = true
    try {
      history.value = await fetchChkrootkitHistory()
      historyError.value = ''
    } catch (reason) {
      historyError.value = reason instanceof Error ? reason.message : 'Falha ao carregar o histórico do chkrootkit.'
    } finally {
      historyLoading.value = false
    }
  }

  async function loadSelected(runID: number): Promise<boolean> {
    if (runID < 1) return false
    selectedLoading.value = true
    try {
      selectedRun.value = await fetchChkrootkitRun(runID)
      return true
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : 'Falha ao ler a varredura.', 'warn')
      return false
    } finally {
      selectedLoading.value = false
    }
  }

  async function load() {
    await Promise.all([loadOverview(), loadHistory()])
    const preferred = overview.value.active || overview.value.latest || history.value[0]
    if (preferred && (!selectedRun.value || !history.value.some((item) => item.id === selectedRun.value?.summary.id))) {
      await loadSelected(preferred.id)
    }
    if (overview.value.active) startPolling(overview.value.active.id)
  }

  async function selectRun(summary: ChkrootkitScanSummary): Promise<boolean> {
    const loaded = await loadSelected(summary.id)
    if (loaded && summary.status === 'running') startPolling(summary.id)
    return loaded
  }

  function stopPolling() {
    if (pollTimer !== undefined) window.clearTimeout(pollTimer)
    pollTimer = undefined
    pollRunID = 0
  }

  function startPolling(runID: number) {
    if (runID < 1) return
    if (pollRunID === runID && pollTimer !== undefined) return
    stopPolling()
    pollRunID = runID
    const tick = async () => {
      try {
        const run = await fetchChkrootkitRun(runID)
        if (selectedRun.value?.summary.id === runID || !selectedRun.value) selectedRun.value = run
        if (run.summary.status === 'running') {
          pollTimer = window.setTimeout(tick, 1500)
          return
        }
        stopPolling()
        await Promise.all([loadOverview(), loadHistory()])
        selectedRun.value = run
        if (run.summary.status === 'completed') {
          showToast('Varredura chkrootkit concluída e armazenada no histórico.', 'ok')
        } else {
          showToast(run.summary.error_message || 'A varredura chkrootkit falhou.', 'warn')
        }
      } catch (reason) {
        pollTimer = window.setTimeout(tick, 2500)
        runtimeError.value = reason instanceof Error ? reason.message : 'Falha ao acompanhar a varredura chkrootkit.'
      }
    }
    void tick()
  }

  async function runScan() {
    if (scanStarting.value || !scanAllowed.value) return
    scanStarting.value = true
    try {
      const run = await startChkrootkitScan()
      selectedRun.value = run
      overview.value = { ...overview.value, scan_state: 'running', active: run.summary }
      history.value = [run.summary, ...history.value.filter((item) => item.id !== run.summary.id)]
      runtimeError.value = ''
      showToast('Varredura iniciada. Você pode permanecer nesta página ou voltar depois.', 'ok')
      startPolling(run.summary.id)
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : 'Falha ao iniciar a varredura chkrootkit.', 'warn')
      await loadOverview()
    } finally {
      scanStarting.value = false
    }
  }

  function findingLabel(kind: ChkrootkitFindingKind): string {
    return ({
      infected_indicator: 'INFECTED',
      vulnerable_disabled: 'VULNERÁVEL/DESATIVADO',
      packet_sniffer: 'SNIFFER',
      warning: 'WARNING',
      suspicious: 'SUSPEITO',
      not_tested: 'NÃO TESTADO',
      not_found: 'NÃO ENCONTRADO',
    } as Record<ChkrootkitFindingKind, string>)[kind]
  }

  function findingTone(kind: ChkrootkitFindingKind): string {
    if (kind === 'infected_indicator' || kind === 'packet_sniffer') return 'pill pill-err'
    if (kind === 'not_tested' || kind === 'not_found') return 'pill pill-gray'
    return 'pill pill-warn'
  }

  function statusTone(status: string): string {
    if (status === 'completed') return 'pill pill-ok'
    if (status === 'running') return 'pill pill-info'
    if (status === 'failed') return 'pill pill-err'
    return 'pill pill-gray'
  }

  function statusLabel(status: string): string {
    if (status === 'completed') return 'Concluído'
    if (status === 'running') return 'Executando'
    if (status === 'failed') return 'Falhou'
    return status || '—'
  }

  function formatTime(value: string): string {
    const timestamp = new Date(value)
    return Number.isNaN(timestamp.getTime())
      ? '—'
      : new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'medium' }).format(timestamp)
  }

  function formatDuration(ms: number): string {
    if (!Number.isFinite(ms) || ms <= 0) return '—'
    const seconds = Math.round(ms / 1000)
    if (seconds < 60) return `${seconds}s`
    const minutes = Math.floor(seconds / 60)
    const rest = seconds % 60
    return `${minutes}m ${rest}s`
  }

  function formatBytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes <= 0) return '—'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
  }

  onMounted(() => { void load() })
  onBeforeUnmount(stopPolling)

  return {
    overview, history, selectedRun, selectedSummary, findings, signals, incomplete, otherCount,
    overviewLoading, historyLoading, selectedLoading, scanStarting, scanBusy, runtimeError, historyError,
    toastVisible, toastMessage, toastTone, scanAllowed, installedLabel, stateLabel, session,
    load, loadOverview, loadHistory, selectRun, runScan, findingLabel, findingTone,
    statusTone, statusLabel, formatTime, formatDuration, formatBytes,
  }
}
