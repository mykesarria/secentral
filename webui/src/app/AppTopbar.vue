<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import type { AppTheme } from './theme'
import type { MetricsStreamState } from '@/features/dashboard/types'

type HealthState = 'online' | 'offline' | 'pending' | 'warning'

const props = defineProps<{
  title: string
  section: string
  description: string
  statusLabel: string
  statusClass: string
  dateLabel: string
  clock: string
  sidebarCollapsed: boolean
  mobileNavigationOpen: boolean
  versionLabel: string
  modeLabel: string
  hostname: string
  osName: string
  currentTheme: AppTheme
  themeLoading: boolean
  statusReady: boolean
  streamState: MetricsStreamState
  managerOnline: boolean
  daemonOnline: boolean
  firewallOnline: boolean
  idsOnline: boolean
  dnsOnline: boolean
  metricsError: string
}>()

const emit = defineEmits<{
  toggleNavigation: []
  toggleTheme: []
}>()

const toolbarRoot = ref<HTMLElement | null>(null)
const systemOpen = ref(false)
const statusOpen = ref(false)

const themeActionLabel = computed(() => (
  props.currentTheme === 'modern-light'
    ? 'Ativar tema escuro'
    : 'Ativar tema claro'
))

const themeIcon = computed(() => (
  props.currentTheme === 'modern-light' ? 'moon' : 'sun'
))

const streamHealth = computed<HealthState>(() => {
  if (props.streamState === 'connected') return 'online'
  if (props.streamState === 'fallback') return 'warning'
  return 'pending'
})

const healthRows = computed(() => [
  { label: 'Telemetria', state: streamHealth.value },
  {
    label: 'Manager',
    state: props.statusReady ? (props.managerOnline ? 'online' : 'offline') : 'pending',
  },
  {
    label: 'Net-Daemon',
    state: props.statusReady ? (props.daemonOnline ? 'online' : 'offline') : 'pending',
  },
  {
    label: 'Firewall',
    state: props.statusReady ? (props.firewallOnline ? 'online' : 'offline') : 'pending',
  },
  {
    label: 'DNS',
    state: props.statusReady ? (props.dnsOnline ? 'online' : 'offline') : 'pending',
  },
  {
    label: 'IDS / IPS',
    state: props.statusReady ? (props.idsOnline ? 'online' : 'offline') : 'pending',
  },
] satisfies Array<{ label: string; state: HealthState }>)

const systemFacts = computed(() => [
  { label: 'Versão', value: props.versionLabel || 'v—' },
  { label: 'Proteção', value: props.modeLabel || '—' },
  { label: 'Hostname', value: props.hostname || '—' },
  { label: 'Sistema', value: props.osName || 'Linux' },
])

const systemChevron = computed(() => systemOpen.value ? 'chevron-up' : 'chevron-down')
const statusChevron = computed(() => statusOpen.value ? 'chevron-up' : 'chevron-down')

function closeMenus() {
  systemOpen.value = false
  statusOpen.value = false
}

function toggleSystem() {
  systemOpen.value = !systemOpen.value
  statusOpen.value = false
}

function toggleStatus() {
  statusOpen.value = !statusOpen.value
  systemOpen.value = false
}

function toggleTheme() {
  closeMenus()
  emit('toggleTheme')
}

function handleDocumentPointer(event: PointerEvent) {
  const target = event.target
  if (!(target instanceof Node) || toolbarRoot.value?.contains(target)) return
  closeMenus()
}

onMounted(() => {
  document.addEventListener('pointerdown', handleDocumentPointer)
})

onBeforeUnmount(() => {
  document.removeEventListener('pointerdown', handleDocumentPointer)
})
</script>

<template>
  <header class="topbar shell-topbar" @keydown.esc="closeMenus">
    <div class="shell-topbar-leading">
      <button
        id="shell-navigation-toggle"
        type="button"
        class="shell-icon-button shell-navigation-toggle"
        :aria-label="sidebarCollapsed ? 'Expandir navegação' : 'Recolher navegação'"
        :title="`${sidebarCollapsed ? 'Expandir' : 'Recolher'} navegação (Ctrl+B)`"
        aria-controls="app-sidebar"
        :aria-expanded="mobileNavigationOpen || !sidebarCollapsed"
        @click="emit('toggleNavigation')"
      >
        <i :data-lucide="sidebarCollapsed ? 'panel-left-open' : 'panel-left-close'" aria-hidden="true"></i>
      </button>

      <div class="shell-page-context">
        <div class="shell-breadcrumb" aria-label="Localização atual">
          <span>SECENTRAL</span>
          <i data-lucide="chevron-right" aria-hidden="true"></i>
          <span>{{ section }}</span>
        </div>
        <div class="shell-page-heading">
          <span class="topbar-title" id="page-title">{{ title }}</span>
          <span class="shell-page-description">{{ description }}</span>
        </div>
      </div>
    </div>

    <div ref="toolbarRoot" class="topbar-right shell-topbar-actions">
      <button
        id="shell-theme-toggle"
        type="button"
        class="shell-icon-button"
        :aria-label="themeActionLabel"
        :title="themeActionLabel"
        :disabled="themeLoading"
        @click="toggleTheme"
      >
        <i :data-lucide="themeIcon" aria-hidden="true"></i>
      </button>

      <div class="shell-clock" aria-label="Data e hora do sistema">
        <span>{{ dateLabel }}</span>
        <strong id="clock">{{ clock }}</strong>
      </div>

      <div class="shell-popover-anchor shell-system-anchor">
        <button
          id="shell-system-toggle"
          type="button"
          class="shell-system-button"
          :aria-expanded="systemOpen"
          aria-haspopup="dialog"
          aria-controls="shell-system-popover"
          :aria-label="systemOpen ? 'Fechar informações do sistema' : 'Abrir informações do sistema'"
          @click="toggleSystem"
        >
          <span class="shell-system-glyph" aria-hidden="true">
            <i data-lucide="server-cog"></i>
          </span>
          <span class="shell-system-summary">
            <span>
              <small>Versão</small>
              <strong>{{ versionLabel || 'v—' }}</strong>
            </span>
            <span>
              <small>Proteção</small>
              <strong>{{ modeLabel || '—' }}</strong>
            </span>
            <span>
              <small>Host</small>
              <strong>{{ hostname || '—' }}</strong>
            </span>
            <span>
              <small>Sistema</small>
              <strong>{{ osName || 'Linux' }}</strong>
            </span>
          </span>
          <i :data-lucide="systemChevron" aria-hidden="true"></i>
        </button>

        <section
          v-if="systemOpen"
          id="shell-system-popover"
          class="shell-popover shell-system-popover"
          role="dialog"
          aria-label="Informações do sistema"
        >
          <header class="shell-popover-header">
            <div>
              <strong>Este SECENTRAL</strong>
              <span>Identidade e modo de operação atuais</span>
            </div>
            <span class="shell-system-state">{{ modeLabel || '—' }}</span>
          </header>
          <dl class="shell-system-grid">
            <div v-for="fact in systemFacts" :key="fact.label">
              <dt>{{ fact.label }}</dt>
              <dd>{{ fact.value }}</dd>
            </div>
          </dl>
        </section>
      </div>

      <div class="shell-popover-anchor shell-health-anchor">
        <button
          id="shell-health-toggle"
          type="button"
          :class="[statusClass, 'shell-health-button']"
          :aria-expanded="statusOpen"
          aria-haspopup="dialog"
          aria-controls="shell-health-popover"
          :aria-label="statusOpen ? 'Fechar painel de saúde operacional' : `Saúde operacional: ${statusLabel}`"
          @click="toggleStatus"
        >
          <span class="shell-health-pulse" aria-hidden="true"></span>
          <span id="top-status">{{ statusLabel }}</span>
          <i :data-lucide="statusChevron" aria-hidden="true"></i>
        </button>

        <section
          v-if="statusOpen"
          id="shell-health-popover"
          class="shell-popover shell-health-popover"
          role="dialog"
          aria-label="Saúde operacional"
        >
          <header class="shell-popover-header">
            <div>
              <strong>Saúde operacional</strong>
              <span>Estado atual dos serviços essenciais</span>
            </div>
            <span :class="statusClass">{{ statusLabel }}</span>
          </header>
          <div class="shell-health-grid">
            <div v-for="item in healthRows" :key="item.label" class="shell-health-row">
              <span :class="['shell-health-dot', `is-${item.state}`]" aria-hidden="true"></span>
              <span>{{ item.label }}</span>
              <strong>{{ item.state === 'online' ? 'Operacional' : item.state === 'offline' ? 'Indisponível' : item.state === 'warning' ? 'Fallback HTTP' : 'Verificando' }}</strong>
            </div>
          </div>
          <p v-if="metricsError" class="shell-health-warning" role="status">{{ metricsError }}</p>
        </section>
      </div>
    </div>
  </header>
</template>
