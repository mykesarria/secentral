<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { AnimatePresence, Motion } from 'motion-v'

import { auditEventPresentation } from '@/features/logs/auditPresentation'
import { fetchAuditOverview } from '@/features/logs/logs.api'
import type { AuditEvent, AuditLevel, AuditService } from '@/features/logs/types'

const events = ref<AuditEvent[]>([])
const loading = ref(false)
const loaded = ref(false)
const error = ref('')
const errorTotal = ref(0)
const warningTotal = ref(0)
const currentPage = ref(1)

const pageSize = 5
const fetchLimit = 100

let refreshTimer: number | undefined
let requestController: AbortController | undefined

const serviceLabels: Record<AuditService, string> = {
  manager: 'Manager',
  netdaemon: 'Net-Daemon',
  nftables: 'Firewall',
  unbound: 'Unbound',
  suricata: 'Suricata',
  dhcp: 'DHCP',
  system: 'Sistema',
}

const pageCount = computed(() => Math.max(1, Math.ceil(events.value.length / pageSize)))
const visibleEvents = computed(() => {
  const offset = (currentPage.value - 1) * pageSize
  return events.value.slice(offset, offset + pageSize)
})
const hasEvents = computed(() => visibleEvents.value.length > 0)

function levelLabel(level: AuditLevel): string {
  return level === 'error' ? 'Erro' : 'Aviso'
}

function countLabel(count: number, singular: string, plural: string): string {
  return `${count} ${count === 1 ? singular : plural}`
}

function eventTitle(event: AuditEvent): string {
  return auditEventPresentation(event).title
}

function eventTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return new Intl.DateTimeFormat('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date)
}

async function loadLogs() {
  requestController?.abort()
  const controller = new AbortController()
  requestController = controller
  loading.value = true
  error.value = ''

  const baseQuery = {
    source: 'all' as const,
    service: 'all' as const,
    minutes: 1440,
    limit: fetchLimit,
    search: '',
  }

  const results = await Promise.allSettled([
    fetchAuditOverview(
      { ...baseQuery, level: 'error' },
      controller.signal,
    ),
    fetchAuditOverview(
      { ...baseQuery, level: 'warning' },
      controller.signal,
    ),
  ])

  if (controller.signal.aborted) return

  const successful = results.flatMap((result) =>
    result.status === 'fulfilled' ? [result.value] : [],
  )
  if (!successful.length) {
    error.value = 'Não foi possível carregar erros e avisos da Auditoria.'
    loading.value = false
    loaded.value = true
    return
  }

  errorTotal.value = results[0].status === 'fulfilled'
    ? results[0].value.summary.totalEvents
    : 0
  warningTotal.value = results[1].status === 'fulfilled'
    ? results[1].value.summary.totalEvents
    : 0

  const unique = new Map<string, AuditEvent>()
  for (const overview of successful) {
    for (const event of overview.events) unique.set(event.id, event)
  }
  events.value = [...unique.values()]
    .filter((event) => event.level === 'error' || event.level === 'warning')
    .sort((left, right) =>
      new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime(),
    )
  currentPage.value = Math.min(currentPage.value, pageCount.value)

  if (successful.length < results.length) {
    error.value = 'Parte dos registros da Auditoria está indisponível.'
  }
  loading.value = false
  loaded.value = true
}

function setPage(page: number) {
  currentPage.value = Math.min(pageCount.value, Math.max(1, page))
}

onMounted(() => {
  void loadLogs()
  refreshTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible') void loadLogs()
  }, 30_000)
})

onBeforeUnmount(() => {
  requestController?.abort()
  if (refreshTimer) window.clearInterval(refreshTimer)
})
</script>

<template>
  <div class="card dashboard-logs-card">
    <div class="card-header">
      <div class="dashboard-logs-heading">
        <span class="card-title">Logs</span>
        <span>Erros e avisos · últimas 24 horas</span>
      </div>
      <div class="dashboard-logs-summary" aria-label="Resumo dos logs">
        <span class="is-error">{{ countLabel(errorTotal, 'erro', 'erros') }}</span>
        <span class="is-warning">{{ countLabel(warningTotal, 'aviso', 'avisos') }}</span>
      </div>
    </div>
    <div class="card-body dashboard-logs-body">
      <AnimatePresence mode="wait">
      <Motion
        v-if="loading && !loaded"
        key="loading"
        class="dashboard-logs-empty"
        :initial="{ opacity: 0, y: 5 }"
        :animate="{ opacity: 1, y: 0 }"
        :exit="{ opacity: 0, y: -4 }"
      >
        <Motion
          as="span"
          class="dashboard-ids-spinner"
          aria-hidden="true"
          :animate="{ rotate: 360 }"
          :transition="{ duration: 0.8, repeat: Infinity, ease: 'linear' }"
        ></Motion>
        Lendo a Auditoria…
      </Motion>
      <Motion
        v-else-if="hasEvents"
        key="events"
        class="dashboard-logs-list"
        :initial="{ opacity: 0, y: 5 }"
        :animate="{ opacity: 1, y: 0 }"
        :exit="{ opacity: 0 }"
      >
        <article
          v-for="event in visibleEvents"
          :key="event.id"
          :class="['dashboard-log-row', `is-${event.level}`]"
        >
          <span class="dashboard-log-level">
            {{ levelLabel(event.level) }}
          </span>
          <div class="dashboard-log-copy">
            <strong>{{ eventTitle(event) }}</strong>
            <span>{{ serviceLabels[event.service] }}</span>
          </div>
          <time :datetime="event.timestamp">
            {{ eventTime(event.timestamp) }}
          </time>
        </article>
      </Motion>
      <Motion
        v-else
        key="empty"
        class="dashboard-logs-empty"
        :initial="{ opacity: 0, y: 5 }"
        :animate="{ opacity: 1, y: 0 }"
        :exit="{ opacity: 0 }"
      >
        <span class="dashboard-logs-ok" aria-hidden="true">✓</span>
        Nenhum erro ou aviso registrado nas últimas 24 horas.
      </Motion>
      </AnimatePresence>
      <div v-if="error" class="dashboard-logs-warning" role="status">
        {{ error }}
      </div>
    </div>
    <footer v-if="loaded && events.length" class="dashboard-logs-pagination">
      <span>{{ events.length.toLocaleString('pt-BR') }} registro(s)</span>
      <div>
        <button
          type="button"
          class="btn btn-ghost"
          :disabled="currentPage <= 1 || loading"
          aria-label="Página anterior dos logs"
          @click="setPage(currentPage - 1)"
        >
          ‹
        </button>
        <span class="num">{{ currentPage }} / {{ pageCount }}</span>
        <button
          type="button"
          class="btn btn-ghost"
          :disabled="currentPage >= pageCount || loading"
          aria-label="Próxima página dos logs"
          @click="setPage(currentPage + 1)"
        >
          ›
        </button>
      </div>
    </footer>
  </div>
</template>
