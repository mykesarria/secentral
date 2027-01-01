<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

type NoticeTone = 'info' | 'warning'

type NoticeEventDetail = {
  tone?: NoticeTone
  title?: string
  messages?: string[]
  message?: string
  duration?: number
  source?: string
}

type Notice = {
  id: string
  signature: string
  tone: NoticeTone
  title: string
  messages: string[]
  expiresAt: number
}

const DEFAULT_NOTICE_DURATION = 45_000
const MAX_NOTICES = 4
const notices = ref<Notice[]>([])
const timers = new Map<string, number>()
let sequence = 0

function normalizeMessages(detail: NoticeEventDetail): string[] {
  const values = [
    ...(Array.isArray(detail.messages) ? detail.messages : []),
    ...(detail.message ? [detail.message] : []),
  ]
  return [...new Set(values.map((value) => String(value).trim()).filter(Boolean))]
}

function dismiss(id: string) {
  const timer = timers.get(id)
  if (timer) window.clearTimeout(timer)
  timers.delete(id)
  notices.value = notices.value.filter((notice) => notice.id !== id)
}

function schedule(notice: Notice, duration: number) {
  const existing = timers.get(notice.id)
  if (existing) window.clearTimeout(existing)
  const remaining = Math.max(1000, duration)
  timers.set(notice.id, window.setTimeout(() => dismiss(notice.id), remaining))
}

function onNotice(event: Event) {
  const detail = (event as CustomEvent<NoticeEventDetail>).detail || {}
  const messages = normalizeMessages(detail)
  if (!messages.length) return

  const tone: NoticeTone = detail.tone === 'info' ? 'info' : 'warning'
  const title = String(detail.title || (tone === 'warning'
    ? 'Operação concluída com avisos'
    : 'Informação')).trim()
  const signature = `${tone}\u0000${title}\u0000${messages.join('\u0000')}`
  const duration = Math.min(Math.max(Number(detail.duration) || DEFAULT_NOTICE_DURATION, 30_000), 60_000)
  const now = Date.now()
  const current = notices.value.find((notice) => notice.signature === signature)

  if (current) {
    current.expiresAt = now + duration
    notices.value = [...notices.value]
    schedule(current, duration)
    return
  }

  const notice: Notice = {
    id: `notice-${now}-${++sequence}`,
    signature,
    tone,
    title,
    messages,
    expiresAt: now + duration,
  }
  notices.value = [notice, ...notices.value].slice(0, MAX_NOTICES)
  const activeIDs = new Set(notices.value.map((item) => item.id))
  for (const id of [...timers.keys()]) {
    if (!activeIDs.has(id)) {
      window.clearTimeout(timers.get(id))
      timers.delete(id)
    }
  }
  schedule(notice, duration)
}

const visibleNotices = computed(() => notices.value)

onMounted(() => {
  window.addEventListener('secentral:notice', onNotice as EventListener)
})

onBeforeUnmount(() => {
  window.removeEventListener('secentral:notice', onNotice as EventListener)
  for (const timer of timers.values()) window.clearTimeout(timer)
  timers.clear()
})
</script>

<template>
  <div v-if="visibleNotices.length" class="global-notice-stack" aria-live="polite" aria-label="Avisos temporários">
    <article
      v-for="notice in visibleNotices"
      :key="notice.id"
      :class="['global-notice', `is-${notice.tone}`]"
      role="status"
    >
      <div class="global-notice-copy">
        <strong>{{ notice.title }}</strong>
        <span>{{ notice.messages[0] }}</span>
        <details v-if="notice.messages.length > 1" class="global-notice-details">
          <summary>Ver {{ notice.messages.length - 1 }} detalhe(s) adicional(is)</summary>
          <ul>
            <li v-for="message in notice.messages.slice(1)" :key="message">{{ message }}</li>
          </ul>
        </details>
      </div>
      <button type="button" class="global-notice-close" aria-label="Fechar aviso" title="Fechar aviso" @click="dismiss(notice.id)">×</button>
    </article>
  </div>
</template>
