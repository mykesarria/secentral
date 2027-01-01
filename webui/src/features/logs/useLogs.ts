import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { csvCell } from '@/shared/utils/csv'
import { fetchAuditOverview } from './logs.api'
import type { AuditEvent, AuditOverview, AuditQuery } from './types'

const emptyOverview = (): AuditOverview => ({
  generatedAt: '',
  events: [],
  services: [],
  summary: {
    totalEvents: 0,
    errors: 0,
    warnings: 0,
    panelActions: 0,
    servicesActive: 0,
    servicesTotal: 0,
  },
  integrity: { verified: false, checked: 0 },
  sources: {
    panel: { available: false },
    journal: { available: false },
    services: { available: false },
    integrity: { available: false },
  },
})

export function useLogs() {
  const overview = ref<AuditOverview>(emptyOverview())
  const loaded = ref(false)
  const loading = ref(false)
  const error = ref('')
  const paused = ref(false)
  const sourceFilter = ref<AuditQuery['source']>('all')
  const serviceFilter = ref<AuditQuery['service']>('all')
  const levelFilter = ref<AuditQuery['level']>('all')
  const periodFilter = ref(1_440)
  const limitFilter = ref(200)
  const search = ref('')
  const expanded = ref(new Set<string>())
  let refreshTimer: number | undefined
  let filterTimer: number | undefined
  let controller: AbortController | undefined

  const sourceWarnings = computed(() =>
    Object.entries(overview.value.sources)
      .filter(([, state]) => !state.available && state.warning)
      .map(([source, state]) => ({ source, message: state.warning ?? '' })),
  )

  async function refresh(silent = false) {
    controller?.abort()
    controller = new AbortController()
    if (!silent) loading.value = true
    try {
      overview.value = await fetchAuditOverview(
        {
          source: sourceFilter.value,
          service: serviceFilter.value,
          level: levelFilter.value,
          minutes: periodFilter.value,
          limit: limitFilter.value,
          search: search.value,
        },
        controller.signal,
      )
      error.value = ''
      loaded.value = true
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === 'AbortError') return
      // Audit records need a proven collection instant. Clear the prior
      // response instead of presenting stale evidence after a failed refresh.
      overview.value = emptyOverview()
      loaded.value = false
      error.value = caught instanceof Error ? caught.message : 'Erro desconhecido.'
    } finally {
      loading.value = false
    }
  }

  function toggleLogPause() {
    paused.value = !paused.value
    if (!paused.value) void refresh()
  }

  function clearLogs() {
    sourceFilter.value = 'all'
    serviceFilter.value = 'all'
    levelFilter.value = 'all'
    periodFilter.value = 1_440
    limitFilter.value = 200
    search.value = ''
  }

  function toggleExpanded(id: string) {
    const next = new Set(expanded.value)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    expanded.value = next
  }

  function isExpanded(id: string) {
    return expanded.value.has(id)
  }

  const exporting = ref(false)

  async function exportCSV(scope: 'all' | 'visible' = 'all') {
    if (exporting.value) return
    exporting.value = true
    try {
      let eventsToExport: AuditEvent[] = []
      if (scope === 'visible' && overview.value.events.length > 0) {
        eventsToExport = overview.value.events
      } else {
        // Fetch full audit dataset matching active filters without the small UI page limit
        const full = await fetchAuditOverview({
          source: sourceFilter.value,
          service: serviceFilter.value,
          level: levelFilter.value,
          minutes: periodFilter.value,
          limit: 50_000,
          search: search.value,
        })
        eventsToExport = full.events || []
      }

      if (!eventsToExport.length) return

      const rows = eventsToExport.map((event) => [
        event.timestamp, event.level, event.source, event.service, event.actor,
        event.clientIp, event.outcome, event.requestId, event.integrity, event.action,
        event.targetType, event.targetId, event.message,
      ].map(csvCell).join(','))
      const csv = [
        ['horario', 'nivel', 'fonte', 'servico', 'ator', 'ip', 'resultado', 'correlacao', 'hash', 'acao', 'tipo_alvo', 'alvo', 'mensagem'].join(','),
        ...rows,
      ].join('\n')
      const blob = new Blob([`\uFEFF${csv}`], { type: 'text/csv;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `secentral-auditoria-${scope === 'visible' ? 'pagina' : 'completo'}-${new Date().toISOString().slice(0, 10)}.csv`
      link.click()
      URL.revokeObjectURL(url)
    } finally {
      exporting.value = false
    }
  }

  onMounted(() => {
    void refresh()
    refreshTimer = window.setInterval(() => {
      if (!paused.value && document.visibilityState === 'visible') void refresh(true)
    }, 8_000)
  })

  onBeforeUnmount(() => {
    controller?.abort()
    if (refreshTimer) window.clearInterval(refreshTimer)
    if (filterTimer) window.clearTimeout(filterTimer)
  })

  watch(
    [sourceFilter, serviceFilter, levelFilter, periodFilter, limitFilter, search],
    () => {
      if (filterTimer) window.clearTimeout(filterTimer)
      filterTimer = window.setTimeout(() => void refresh(), 260)
    },
  )

  return {
    overview,
    loaded,
    loading,
    error,
    paused,
    sourceFilter,
    serviceFilter,
    levelFilter,
    periodFilter,
    limitFilter,
    search,
    sourceWarnings,
    refresh,
    toggleLogPause,
    clearLogs,
    toggleExpanded,
    isExpanded,
    exportCSV,
    exporting,
  }
}

export function auditDateTime(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleString('pt-BR', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

export function auditRelativeTime(value: string) {
  const timestamp = new Date(value).getTime()
  if (!Number.isFinite(timestamp)) return ''
  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1_000))
  if (seconds < 60) return `há ${seconds}s`
  if (seconds < 3_600) return `há ${Math.floor(seconds / 60)}min`
  if (seconds < 86_400) return `há ${Math.floor(seconds / 3_600)}h`
  return `há ${Math.floor(seconds / 86_400)}d`
}

export function auditEventHasDetails(event: AuditEvent) {
  return Boolean(
    event.actor || event.clientIp || event.targetId || event.requestId || event.integrity || event.pid || event.unit ||
      (event.details && Object.keys(event.details).length),
  )
}
