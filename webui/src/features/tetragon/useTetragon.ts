import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { controlManagedService } from '@/shared/api/managedServices'
import { useTransientToast } from '@/shared/ui/useTransientToast'
import { useSecuritySession } from '@/features/security/useSecuritySession'
import { fetchGeneralSettings, saveGeneralSettings, type GeneralSettingsData } from '@/features/settings/settings.api'
import { tetragonCategoryLabels } from './tetragon.catalog'
import { fetchTetragonEvents, fetchTetragonOverview, runTetragonProbe, updateTetragonPolicy } from './tetragon.api'
import type {
  TetragonCategory,
  TetragonEventPage,
  TetragonOverview,
  TetragonProbeResult,
  TetragonTab,
} from './types'

const emptyOverview = (): TetragonOverview => ({
  runtime: { installed: false, service_status: 'unknown', service_enabled: false, socket_available: false, event_log_ready: false, event_log_bytes: 0, operating_mode: 'host', observed_at: '' },
  compatibility: [], policies: [], tetra_available: false, warnings: [],
})
const emptyEvents = (): TetragonEventPage => ({ generated_at: '', since_minutes: 60, limit: 200, log_available: false, log_bytes: 0, events: [] })

export function useTetragon() {
  const overview = ref<TetragonOverview>(emptyOverview())
  const eventPage = ref<TetragonEventPage>(emptyEvents())
  const probe = ref<TetragonProbeResult | null>(null)
  const activeTab = ref<TetragonTab>('overview')
  const eventSearch = ref('')
  const eventCategory = ref<TetragonCategory>('all')
  const overviewLoading = ref(false)
  const eventsLoading = ref(false)
  const probeBusy = ref(false)
  const serviceBusy = ref('')
  const policyBusy = ref('')
  const modeBusy = ref(false)
  const modeSettings = ref<GeneralSettingsData | null>(null)
  const modeCandidate = ref<'host' | 'gateway'>('host')
  const overviewError = ref('')
  const eventsError = ref('')
  const { toastVisible, toastMessage, toastTone, showToast } = useTransientToast(4_000)
  const session = useSecuritySession()
  let refreshTimer: number | undefined

  const running = computed(() => overview.value.runtime.service_status === 'active')
  const serviceLabel = computed(() => ({ active: 'Ativo', inactive: 'Parado', failed: 'Falha', not_installed: 'Não instalado', unknown: 'Indisponível' } as Record<string, string>)[overview.value.runtime.service_status] || overview.value.runtime.service_status)
  const statusPillClass = computed(() => running.value ? 'pill pill-ok' : overview.value.runtime.service_status === 'failed' ? 'pill pill-err' : 'pill pill-gray')
  const modeDirty = computed(() => modeCandidate.value !== overview.value.runtime.operating_mode)
  const modeNetworkWarning = computed(() => modeSettings.value?.networkWarning || '')
  const filteredEvents = computed(() => {
    const search = eventSearch.value.trim().toLocaleLowerCase('pt-BR')
    return eventPage.value.events.filter((event) => {
      if (eventCategory.value !== 'all' && event.category !== eventCategory.value) return false
      return !search || [event.event_type, event.process, event.detail, tetragonCategoryLabels[event.category]]
        .filter((value): value is string => Boolean(value))
        .some((value) => value.toLocaleLowerCase('pt-BR').includes(search))
    })
  })

  async function loadOverview() {
    if (overviewLoading.value) return
    overviewLoading.value = true
    try {
      const previousRuntimeMode = overview.value.runtime.operating_mode
      const hadPendingModeEdit = modeCandidate.value !== previousRuntimeMode
      const nextOverview = await fetchTetragonOverview()
      overview.value = nextOverview
      if (!hadPendingModeEdit) modeCandidate.value = nextOverview.runtime.operating_mode
      overviewError.value = ''
    } catch (error) {
      overview.value = emptyOverview()
      overviewError.value = error instanceof Error ? error.message : 'Falha ao ler o estado do Tetragon.'
    } finally { overviewLoading.value = false }
  }

  async function loadOperatingMode() {
    try {
      const previousRuntimeMode = overview.value.runtime.operating_mode
      const hadPendingModeEdit = modeCandidate.value !== previousRuntimeMode
      const settings = await fetchGeneralSettings()
      modeSettings.value = settings
      if (!hadPendingModeEdit) modeCandidate.value = settings.mode
    } catch {
      modeSettings.value = null
    }
  }

  async function applyOperatingMode() {
    if (modeBusy.value || !modeDirty.value) return
    if (!session.canAdmin.value) {
      showToast('A alteração do modo Host/Gateway exige perfil Administrador.', 'warn')
      return
    }
    modeBusy.value = true
    try {
      const current = await fetchGeneralSettings()
      const saved = await saveGeneralSettings({ ...current, mode: modeCandidate.value })
      modeSettings.value = saved
      modeCandidate.value = saved.mode
      await loadOverview()
      showToast(saved.restartRequired
        ? 'Modo salvo. O backend informou que ainda há reconciliação/reinício pendente.'
        : `Modo ${saved.mode === 'gateway' ? 'Gateway' : 'Host'} aplicado pelo controlador de rede.`, saved.restartRequired ? 'warn' : 'ok')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Falha ao alterar o modo operacional.', 'warn')
      await loadOperatingMode()
    } finally {
      modeBusy.value = false
    }
  }

  async function setPolicy(id: string, enabled: boolean) {
    if (policyBusy.value) return
    if (!session.canAdmin.value) {
      showToast('A alteração de políticas Tetragon exige perfil Administrador.', 'warn')
      return
    }
    policyBusy.value = id
    try {
      const result = await updateTetragonPolicy(id, enabled)
      await Promise.all([loadOverview(), running.value ? loadEvents() : Promise.resolve()])
      showToast(result.restarted
        ? 'Política atualizada e Tetragon reiniciado com a nova configuração.'
        : result.policy.restart_required
          ? 'Política persistida; será carregada no próximo início do Tetragon.'
          : 'Política atualizada.', 'ok')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Falha ao alterar política Tetragon.', 'warn')
      await loadOverview()
    } finally {
      policyBusy.value = ''
    }
  }

  async function loadEvents() {
    if (eventsLoading.value) return
    eventsLoading.value = true
    try { eventPage.value = await fetchTetragonEvents(); eventsError.value = '' } catch (error) {
      eventPage.value = emptyEvents()
      eventsError.value = error instanceof Error ? error.message : 'Falha ao ler eventos do Tetragon.'
    } finally { eventsLoading.value = false }
  }

  async function runProbe(runtime: boolean) {
    if (probeBusy.value) return
    if (!session.canAdmin.value) {
      showToast('O diagnóstico Tetragon exige perfil Administrador.', 'warn')
      return
    }
    probeBusy.value = true
    try {
      probe.value = await runTetragonProbe(runtime)
      showToast(runtime ? 'Teste eBPF concluído. Veja o resultado técnico abaixo.' : 'Diagnóstico de configuração concluído.', 'ok')
      await loadOverview()
    } catch (error) { showToast(error instanceof Error ? error.message : 'Falha ao executar o diagnóstico.', 'warn') } finally { probeBusy.value = false }
  }

  async function controlService(action: 'start' | 'stop' | 'restart') {
    if (serviceBusy.value || !overview.value.runtime.installed) return
    if (!session.canAdmin.value) {
      showToast('O controle do serviço Tetragon exige perfil Administrador.', 'warn')
      return
    }
    serviceBusy.value = action
    try {
      await controlManagedService('tetragon', action)
      await Promise.all([loadOverview(), loadEvents()])
      showToast(action === 'start'
        ? 'Tetragon iniciado em modo de observação.'
        : action === 'restart'
          ? 'Tetragon reiniciado e o estado foi verificado novamente.'
          : 'Tetragon parado.', 'ok')
    } catch (error) { showToast(error instanceof Error ? error.message : 'Falha ao alterar o serviço Tetragon.', 'warn') } finally { serviceBusy.value = '' }
  }

  function selectTab(tab: TetragonTab) { activeTab.value = tab; if (tab === 'events') void loadEvents() }
  function formatTime(value: string): string {
    const timestamp = new Date(value)
    return Number.isNaN(timestamp.getTime()) ? 'Horário não informado' : new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'medium' }).format(timestamp)
  }

  onMounted(() => {
    void loadOverview(); void loadEvents(); void loadOperatingMode()
    refreshTimer = window.setInterval(() => { void loadOverview(); if (running.value) void loadEvents() }, 30_000)
  })
  onBeforeUnmount(() => { if (refreshTimer !== undefined) window.clearInterval(refreshTimer) })

  return { overview, eventPage, probe, activeTab, eventSearch, eventCategory, overviewLoading, eventsLoading, probeBusy, serviceBusy, policyBusy, modeBusy, modeSettings, modeCandidate, modeDirty, modeNetworkWarning, overviewError, eventsError, toastVisible, toastMessage, toastTone, running, serviceLabel, statusPillClass, filteredEvents, session, loadOverview, loadEvents, loadOperatingMode, applyOperatingMode, setPolicy, runProbe, controlService, selectTab, formatTime }
}
