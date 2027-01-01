<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { pages, type PageId } from './pageRegistry'

type SessionRole = 'admin' | 'operator' | 'readonly' | ''
const logoPath = '/secentral-logo.png'

const props = defineProps<{
  activePage: PageId
  collapsed: boolean
  mobileOpen: boolean
  username: string
  sessionRole: SessionRole
  idleTimeoutSeconds: number
  firewallOnline: boolean
  idsOnline: boolean
  dnsOnline: boolean
  statusReady: boolean
}>()

const emit = defineEmits<{
  navigate: [page: PageId]
  closeMobile: []
  navigateSettings: []
  logout: []
}>()

const accountRoot = ref<HTMLElement | null>(null)
const accountOpen = ref(false)

const accountInitial = computed(() => (
  props.username.trim().charAt(0).toUpperCase() || 'U'
))

const roleLabel = computed(() => ({
  admin: 'Administrador',
  operator: 'Operador',
  readonly: 'Somente leitura',
  '': 'Sessão local',
})[props.sessionRole])

const accountChevron = computed(() => accountOpen.value ? 'chevron-up' : 'chevron-down')

const formattedTimeout = computed(() => {
  const seconds = props.idleTimeoutSeconds
  if (!Number.isFinite(seconds) || seconds <= 0) return 'sessão local'
  if (seconds < 60) return `${seconds}s de inatividade`
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return `${minutes} min de inatividade`
  const hours = Math.floor(minutes / 60)
  const rem = minutes % 60
  return rem === 0 ? `${hours}h de inatividade` : `${hours}h ${rem}min de inatividade`
})

const navigationGroups: ReadonlyArray<{
  id: string
  label: string
  pages: readonly PageId[]
}> = [
  {
    id: 'operation',
    label: 'Operação',
    pages: ['dashboard', 'firewall', 'nat', 'connections'],
  },
  {
    id: 'protection',
    label: 'Proteção',
    pages: ['dns', 'idsips', 'vpn'],
  },
  {
    id: 'administration',
    label: 'Administração',
    pages: ['network', 'system', 'tetragon', 'logs'],
  },
]

function statusClass(page: PageId): string | undefined {
  if (!['firewall', 'idsips', 'dns'].includes(page)) return undefined
  if (!props.statusReady) return 'shell-service-dot is-pending'
  if (page === 'firewall') {
    return props.firewallOnline
      ? 'shell-service-dot is-online'
      : 'shell-service-dot is-offline'
  }
  if (page === 'idsips') {
    return props.idsOnline
      ? 'shell-service-dot is-online'
      : 'shell-service-dot is-offline'
  }
  return props.dnsOnline
    ? 'shell-service-dot is-online'
    : 'shell-service-dot is-offline'
}

function statusLabel(page: PageId): string | undefined {
  if (!props.statusReady && ['firewall', 'idsips', 'dns'].includes(page)) {
    return 'Estado ainda não confirmado'
  }
  if (page === 'firewall') return props.firewallOnline ? 'Firewall operacional' : 'Firewall indisponível'
  if (page === 'idsips') return props.idsOnline ? 'Suricata operacional' : 'Suricata indisponível'
  if (page === 'dns') return props.dnsOnline ? 'Unbound operacional' : 'Unbound indisponível'
  return undefined
}

function navigate(page: PageId) {
  accountOpen.value = false
  emit('navigate', page)
  emit('closeMobile')
}

function toggleAccount() {
  accountOpen.value = !accountOpen.value
}

function openSettings() {
  accountOpen.value = false
  emit('navigateSettings')
  emit('closeMobile')
}

function logout() {
  accountOpen.value = false
  emit('logout')
}

function handleDocumentPointer(event: PointerEvent) {
  const target = event.target
  if (!(target instanceof Node) || accountRoot.value?.contains(target)) return
  accountOpen.value = false
}

onMounted(() => {
  document.addEventListener('pointerdown', handleDocumentPointer)
})

onBeforeUnmount(() => {
  document.removeEventListener('pointerdown', handleDocumentPointer)
})
</script>

<template>
  <aside
    id="app-sidebar"
    class="sidebar shell-sidebar"
    :class="{
      'is-collapsed': collapsed,
      'is-mobile-open': mobileOpen,
    }"
    aria-label="Navegação principal"
    @keydown.esc="accountOpen = false"
  >
    <header class="shell-brand">
      <div class="shell-brand-mark" aria-hidden="true">
        <img :src="logoPath" alt="">
      </div>
      <div class="shell-brand-copy">
        <strong>SECENTRAL</strong>
        <span>Console de segurança</span>
      </div>
      <button
        type="button"
        class="shell-mobile-close"
        aria-label="Fechar navegação"
        @click="emit('closeMobile')"
      >
        <i data-lucide="x" aria-hidden="true"></i>
      </button>
    </header>

    <nav class="shell-navigation" aria-label="Módulos do SECENTRAL">
      <section
        v-for="group in navigationGroups"
        :key="group.id"
        class="shell-nav-group"
        :aria-labelledby="`shell-nav-${group.id}`"
      >
        <h2 :id="`shell-nav-${group.id}`" class="shell-nav-heading">
          {{ group.label }}
        </h2>
        <button
          v-for="page in group.pages"
          :key="page"
          type="button"
          class="nav-item-slim app-nav-button shell-nav-item"
          :class="{ active: activePage === page }"
          :data-page="page"
          :title="collapsed ? pages[page].label : undefined"
          :aria-label="collapsed ? pages[page].label : undefined"
          :aria-current="activePage === page ? 'page' : undefined"
          @click="navigate(page)"
        >
          <span class="shell-nav-icon" aria-hidden="true">
            <i :data-lucide="pages[page].icon"></i>
            <span
              v-if="statusClass(page)"
              :class="statusClass(page)"
            ></span>
          </span>
          <span class="nav-label">{{ pages[page].label }}</span>
          <span
            v-if="statusLabel(page)"
            class="sr-only"
          >{{ statusLabel(page) }}</span>
        </button>
      </section>
    </nav>

    <footer ref="accountRoot" class="shell-sidebar-account">
      <div class="shell-popover-anchor shell-account-anchor">
        <button
          id="shell-account-toggle"
          type="button"
          class="shell-account-button"
          :aria-expanded="accountOpen"
          aria-haspopup="dialog"
          aria-controls="shell-account-popover"
          :aria-label="accountOpen ? 'Fechar menu da conta' : 'Abrir menu da conta'"
          @click="toggleAccount"
        >
          <span class="shell-avatar" aria-hidden="true">{{ accountInitial }}</span>
          <span class="shell-account-summary">
            <strong>{{ username || 'Usuário' }}</strong>
            <small>{{ roleLabel }}</small>
          </span>
          <i :data-lucide="accountChevron" aria-hidden="true"></i>
        </button>

        <section
          v-if="accountOpen"
          id="shell-account-popover"
          class="shell-popover shell-account-popover"
          role="dialog"
          aria-label="Conta atual"
        >
          <header class="shell-account-header">
            <span class="shell-avatar is-large" aria-hidden="true">{{ accountInitial }}</span>
            <div>
              <strong>{{ username || 'Usuário' }}</strong>
              <span>{{ roleLabel }} · {{ formattedTimeout }}</span>
            </div>
          </header>
          <div class="shell-account-actions">
            <button type="button" @click="openSettings">
              <i data-lucide="settings" aria-hidden="true"></i>
              <span>Configurações</span>
            </button>
            <button type="button" class="is-danger" @click="logout">
              <i data-lucide="log-out" aria-hidden="true"></i>
              <span>Encerrar sessão</span>
            </button>
          </div>
        </section>
      </div>
    </footer>
  </aside>
</template>
