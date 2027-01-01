import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { useTransientToast } from '@/shared/ui/useTransientToast'
import { fetchLynisHistory, fetchLynisOverview, fetchLynisRun, runLynisAudit } from './lynis.api'
import type { LynisOverview, LynisRun, LynisScanSummary } from './lynis.types'
import { useSecuritySession } from './useSecuritySession'

const emptyOverview = (): LynisOverview => ({
  runtime: {
    installed: false,
    ready: false,
    timer_status: 'not-found',
    timer_enabled: false,
    timer_masked: false,
    service_status: 'not-found',
    service_active: false,
    schedule_safe: false,
    scan_running: false,
    operating_mode: 'host',
    observed_at: '',
  },
  scan_state: 'idle',
})

export function useLynis() {
  const overview = ref<LynisOverview>(emptyOverview())
  const history = ref<LynisScanSummary[]>([])
  const selectedRun = ref<LynisRun | null>(null)
  const overviewLoading = ref(false)
  const historyLoading = ref(false)
  const selectedLoading = ref(false)
  const auditStarting = ref(false)
  const runtimeError = ref('')
  const historyError = ref('')
  const { toastVisible, toastMessage, toastTone, showToast } = useTransientToast(6_000)
  const session = useSecuritySession()
  let pollTimer: number | undefined
  let pollRunID = 0

  const findings = computed(() => selectedRun.value?.findings || [])
  const report = computed(() => selectedRun.value?.report || [])
  const warnings = computed(() => findings.value.filter((item) => item.kind === 'warning'))
  const suggestions = computed(() => findings.value.filter((item) => item.kind === 'suggestion'))
  const selectedSummary = computed(() => selectedRun.value?.summary || overview.value.active || overview.value.latest)
  const auditBusy = computed(() => auditStarting.value || overview.value.scan_state === 'running')
  const auditAllowed = computed(() => session.canScan.value && overview.value.runtime.ready && !auditBusy.value)
  const installedLabel = computed(() => {
    const runtime = overview.value.runtime
    if (!runtime.installed) return 'Não instalado'
    if (runtime.ready) return 'Pronto para auditoria'
    if (runtime.issue_code === 'runtime_integrity') return 'Integridade inválida'
    if (runtime.scan_running) return 'Auditoria em execução'
    if (!runtime.schedule_safe) return 'Agendamento externo ativo'
    return 'Revisar instalação'
  })
  const stateLabel = computed(() => ({
    idle: 'Nunca executado',
    running: 'Executando',
    completed: 'Concluído',
    failed: 'Falhou',
  })[overview.value.scan_state] || 'Indisponível')

  async function loadOverview() {
    if (overviewLoading.value) return
    overviewLoading.value = true
    try {
      overview.value = await fetchLynisOverview()
      runtimeError.value = ''
    } catch (reason) {
      runtimeError.value = reason instanceof Error ? reason.message : 'Falha ao carregar o estado do Lynis.'
    } finally {
      overviewLoading.value = false
    }
  }

  async function loadHistory() {
    if (historyLoading.value) return
    historyLoading.value = true
    try {
      history.value = await fetchLynisHistory()
      historyError.value = ''
    } catch (reason) {
      historyError.value = reason instanceof Error ? reason.message : 'Falha ao carregar o histórico do Lynis.'
    } finally {
      historyLoading.value = false
    }
  }

  async function loadSelected(runID: number): Promise<boolean> {
    if (runID < 1) return false
    selectedLoading.value = true
    try {
      selectedRun.value = await fetchLynisRun(runID)
      return true
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : 'Falha ao ler a auditoria.', 'warn')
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

  async function selectRun(summary: LynisScanSummary): Promise<boolean> {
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
        const run = await fetchLynisRun(runID)
        if (selectedRun.value?.summary.id === runID || !selectedRun.value) selectedRun.value = run
        if (run.summary.status === 'running') {
          pollTimer = window.setTimeout(tick, 1500)
          return
        }
        stopPolling()
        await Promise.all([loadOverview(), loadHistory()])
        selectedRun.value = run
        if (run.summary.status === 'completed') {
          showToast('Auditoria Lynis concluída e armazenada no histórico.', 'ok')
        } else {
          showToast(run.summary.error_message || 'A auditoria Lynis falhou.', 'warn')
        }
      } catch (reason) {
        pollTimer = window.setTimeout(tick, 2500)
        runtimeError.value = reason instanceof Error ? reason.message : 'Falha ao acompanhar a auditoria Lynis.'
      }
    }
    void tick()
  }

  async function runAudit() {
    if (auditStarting.value || !auditAllowed.value) return
    auditStarting.value = true
    try {
      const run = await runLynisAudit()
      selectedRun.value = run
      overview.value = { ...overview.value, scan_state: 'running', active: run.summary }
      history.value = [run.summary, ...history.value.filter((item) => item.id !== run.summary.id)]
      runtimeError.value = ''
      showToast('Auditoria iniciada. Ela continua no servidor mesmo que você saia desta tela.', 'ok')
      startPolling(run.summary.id)
    } catch (reason) {
      showToast(reason instanceof Error ? reason.message : 'Falha ao iniciar a auditoria Lynis.', 'warn')
      await loadOverview()
    } finally {
      auditStarting.value = false
    }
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
    return `${Math.floor(seconds / 60)}m ${seconds % 60}s`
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
    overview, history, selectedRun, selectedSummary, findings, report, warnings, suggestions,
    overviewLoading, historyLoading, selectedLoading, auditStarting, auditBusy, runtimeError, historyError,
    toastVisible, toastMessage, toastTone, auditAllowed, installedLabel, stateLabel, session,
    load, loadOverview, loadHistory, selectRun, runAudit, statusTone, statusLabel,
    formatTime, formatDuration, formatBytes,
  }
}
