<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { MotionConfig } from 'motion-v'

import {
  fetchCurrentSession,
  logoutCurrentSession,
} from '@/features/settings/settings.api'

import AppSidebar from './AppSidebar.vue'
import AppTopbar from './AppTopbar.vue'
import FirstLoginPasswordModal from './FirstLoginPasswordModal.vue'
import GlobalNoticeCenter from '@/shared/ui/GlobalNoticeCenter.vue'
import {
  startSessionActivity,
  stopSessionActivity,
} from '@/shared/auth/sessionActivity'
import { useAppNavigation } from './useAppNavigation'
import { flushPendingThemeNotice, useAppTheme } from './theme'
import {
  startShellRuntime,
  stopShellRuntime,
  useShellRuntimeState,
} from './useShellRuntime'

import './app-shell.css'

const { activePage, activeDefinition, navigate } = useAppNavigation()
const runtime = useShellRuntimeState()
const theme = useAppTheme()

const pageComponent = computed(() => activeDefinition.value.component)
const pageTitle = computed(() => activeDefinition.value.label)
const documentTitle = computed(() => activeDefinition.value.title)
const pageSection = computed(() => activeDefinition.value.section)
const pageDescription = computed(() => activeDefinition.value.description)
const reducedMotion = computed(() => theme.currentEffects.value === 'reduced' ? 'always' : 'user')
const sessionReady = ref(false)
const sessionChecking = ref(false)
const sessionError = ref('')
const firstLoginRequired = ref(false)
const sessionUsername = ref('')
const sessionRole = ref<'admin' | 'operator' | 'readonly' | ''>('')
const sessionIdleTimeoutSeconds = ref(0)
const sidebarCollapsed = ref(true)
const mobileNavigationOpen = ref(false)
const mobileLayout = ref(false)

const SIDEBAR_STORAGE_KEY = 'secentral.sidebar.collapsed'
const MOBILE_NAVIGATION_QUERY = '(max-width: 900px)'
let mobileQuery: MediaQueryList | undefined

const transition = {
  duration: 0.18,
  ease: [0.22, 1, 0.36, 1] as [number, number, number, number],
}

function refreshIcons() {
  void nextTick(() => {
    window.lucide?.createIcons()
  })
}

function storedSidebarState(): boolean {
  try {
    const stored = window.localStorage.getItem(SIDEBAR_STORAGE_KEY)
    return stored === null ? true : stored === 'true'
  } catch {
    return true
  }
}

function persistSidebarState() {
  try {
    window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(sidebarCollapsed.value))
  } catch {
    // The layout remains valid for the current session when storage is unavailable.
  }
}

function syncMobileLayout(event: MediaQueryList | MediaQueryListEvent) {
  mobileLayout.value = event.matches
  if (!event.matches) mobileNavigationOpen.value = false
}

function toggleNavigation() {
  if (mobileLayout.value) {
    mobileNavigationOpen.value = !mobileNavigationOpen.value
  } else {
    sidebarCollapsed.value = !sidebarCollapsed.value
    persistSidebarState()
  }
  refreshIcons()
}

function closeMobileNavigation() {
  mobileNavigationOpen.value = false
}

function handleShellShortcut(event: KeyboardEvent) {
  if (event.key === 'Escape' && mobileNavigationOpen.value) {
    mobileNavigationOpen.value = false
    return
  }
  if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'b') return
  const target = event.target
  if (
    target instanceof HTMLInputElement
    || target instanceof HTMLTextAreaElement
    || target instanceof HTMLSelectElement
    || (target instanceof HTMLElement && target.isContentEditable)
  ) return
  event.preventDefault()
  toggleNavigation()
}

async function toggleTheme() {
  const nextTheme = theme.currentTheme.value === 'modern-light'
    ? 'modern-dark'
    : 'modern-light'
  await theme.setTheme(nextTheme)
  refreshIcons()
}

function navigateSettings() {
  navigate('system')
}

async function bootstrapSession() {
  if (sessionChecking.value) return
  sessionChecking.value = true
  sessionReady.value = false
  sessionError.value = ''
  stopShellRuntime()
  stopSessionActivity()

  try {
    const session = await fetchCurrentSession()
    sessionUsername.value = session.username
    sessionRole.value = session.role
    sessionIdleTimeoutSeconds.value = session.idleTimeoutSeconds
    firstLoginRequired.value = session.mustChangePassword
    startSessionActivity()
    if (!session.mustChangePassword) startShellRuntime()
  } catch (error) {
    firstLoginRequired.value = false
    sessionError.value = error instanceof Error
      ? error.message
      : 'Não foi possível validar a sessão atual.'
  } finally {
    sessionReady.value = true
    sessionChecking.value = false
    await nextTick()
    if (!firstLoginRequired.value) flushPendingThemeNotice()
    refreshIcons()
  }
}

async function leaveSession() {
  stopSessionActivity()
  try {
    await logoutCurrentSession()
  } catch {
    // Redireciona mesmo se a sessão já tiver sido invalidada no servidor.
  }
  window.location.replace('/?reason=logout')
}

watch(activePage, () => {
  document.title = `${documentTitle.value} · SECENTRAL`
  mobileNavigationOpen.value = false
  refreshIcons()
})

onMounted(() => {
  sidebarCollapsed.value = storedSidebarState()
  mobileQuery = window.matchMedia(MOBILE_NAVIGATION_QUERY)
  syncMobileLayout(mobileQuery)
  mobileQuery.addEventListener('change', syncMobileLayout)
  window.addEventListener('keydown', handleShellShortcut)
  void bootstrapSession()
  document.title = `${documentTitle.value} · SECENTRAL`
  refreshIcons()
})

onBeforeUnmount(() => {
  mobileQuery?.removeEventListener('change', syncMobileLayout)
  window.removeEventListener('keydown', handleShellShortcut)
  stopShellRuntime()
  stopSessionActivity()
})
</script>

<template>
  <MotionConfig :reduced-motion="reducedMotion" :transition="transition">
    <div class="app">
      <AppSidebar
        :active-page="activePage"
        :collapsed="sidebarCollapsed"
        :mobile-open="mobileNavigationOpen"
        :username="sessionUsername"
        :session-role="sessionRole"
        :idle-timeout-seconds="sessionIdleTimeoutSeconds"
        :firewall-online="runtime.firewallOnline.value"
        :ids-online="runtime.idsOnline.value"
        :dns-online="runtime.dnsOnline.value"
        :status-ready="runtime.metricsReady.value"
        @navigate="navigate"
        @close-mobile="closeMobileNavigation"
        @navigate-settings="navigateSettings"
        @logout="leaveSession"
      />

      <button
        type="button"
        class="shell-sidebar-scrim"
        :class="{ 'is-visible': mobileNavigationOpen }"
        :aria-hidden="!mobileNavigationOpen"
        :tabindex="mobileNavigationOpen ? 0 : -1"
        aria-label="Fechar navegação"
        @click="closeMobileNavigation"
      ></button>

      <div class="main">
        <AppTopbar
          :title="pageTitle"
          :section="pageSection"
          :description="pageDescription"
          :status-label="runtime.topbarStatus.value.label"
          :status-class="runtime.topbarStatus.value.className"
          :date-label="runtime.dateLabel.value"
          :clock="runtime.clock.value"
          :sidebar-collapsed="sidebarCollapsed"
          :mobile-navigation-open="mobileNavigationOpen"
          :version-label="runtime.versionLabel.value"
          :mode-label="runtime.modeLabel.value"
          :hostname="runtime.metrics.value.hostname"
          :os-name="runtime.osNameLabel.value"
          :current-theme="theme.currentTheme.value"
          :theme-loading="theme.themeLoading.value"
          :status-ready="runtime.metricsReady.value"
          :stream-state="runtime.streamState.value"
          :manager-online="runtime.managerOnline.value"
          :daemon-online="runtime.daemonOnline.value"
          :firewall-online="runtime.firewallOnline.value"
          :ids-online="runtime.idsOnline.value"
          :dns-online="runtime.dnsOnline.value"
          :metrics-error="runtime.metricsError.value"
          @toggle-navigation="toggleNavigation"
          @toggle-theme="toggleTheme"
        />

        <GlobalNoticeCenter v-if="sessionReady && !firstLoginRequired" />

        <div v-if="!sessionReady" class="app-session-state" aria-live="polite">
          <span class="app-session-spinner" aria-hidden="true"></span>
          <strong>Validando sessão…</strong>
          <small>Confirmando as condições de acesso antes de carregar o painel.</small>
        </div>

        <div v-else-if="sessionError" class="app-session-state is-error" role="alert">
          <i data-lucide="circle-alert" aria-hidden="true"></i>
          <strong>Não foi possível validar a sessão</strong>
          <small>{{ sessionError }}</small>
          <div class="app-session-actions">
            <button type="button" class="btn btn-ghost" @click="leaveSession">Sair</button>
            <button type="button" class="btn btn-primary" :disabled="sessionChecking" @click="bootstrapSession">
              Tentar novamente
            </button>
          </div>
        </div>

        <Transition name="app-page" mode="out-in" v-else-if="!firstLoginRequired" @after-enter="refreshIcons">
          <component
            :is="pageComponent"
            :key="activePage"
            class="active"
          />
        </Transition>
      </div>
    </div>

    <FirstLoginPasswordModal
      v-if="sessionReady && firstLoginRequired"
      :username="sessionUsername"
    />
  </MotionConfig>
</template>
