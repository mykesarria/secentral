<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { AnimatePresence, Motion, animate, useReducedMotion } from 'motion-v'

import type { SystemUpdates } from '../types'
import DashboardAnimatedValue from './DashboardAnimatedValue.vue'
import DashboardMotionButton from './DashboardMotionButton.vue'

const props = defineProps<{
  updates: SystemUpdates
  loaded: boolean
  loading: boolean
  forcedCheck: boolean
  checkFailed: boolean
  error: string
  checkLabel: string
}>()

const emit = defineEmits<{
  check: []
  open: []
}>()

interface PlaybackControl {
  stop(): void
}

type UpdateGaugePhase = 'idle' | 'checking' | 'result' | 'error'

const reducedMotion = useReducedMotion()
const updateGaugePhase = ref<UpdateGaugePhase>('idle')
const updateCheckProgress = ref(0)
const updateResultVersion = ref(0)
const displayedUpdatesLoaded = ref(false)
const displayedUpdates = ref({ total: 0, security: 0, kernel: '' })
let updateProgressPlayback: PlaybackControl | undefined
let lastRenderedProgress = -1

const updatesNormalCount = computed(() =>
  Math.max(0, displayedUpdates.value.total - displayedUpdates.value.security),
)
const updateGaugeStroke = computed(() => {
  if (updateGaugePhase.value === 'error') return 'var(--red3)'
  if (updateGaugePhase.value === 'result') {
    return displayedUpdates.value.total > 0 ? 'var(--blue4)' : 'var(--green3)'
  }
  return 'var(--chart-primary)'
})
const updateGaugeDash = computed(() =>
  updateGaugePhase.value === 'checking' ? '84 192.46' : '276.46 0',
)
const updateGaugeResultKey = computed(() =>
  `result-${updateResultVersion.value}-${displayedUpdates.value.total}`,
)

function renderProgress(latest: number, force = false) {
  const rounded = Math.max(0, Math.min(100, Math.round(latest)))
  if (!force && rounded === lastRenderedProgress) return
  lastRenderedProgress = rounded
  updateCheckProgress.value = rounded
}

function settleUpdateGauge(phase: UpdateGaugePhase) {
  if (phase === 'result' || phase === 'error') {
    displayedUpdatesLoaded.value = props.loaded
    displayedUpdates.value = {
      total: props.updates.total,
      security: props.updates.security,
      kernel: props.updates.kernel,
    }
  }
  updateGaugePhase.value = phase
  updateResultVersion.value += 1
}

watch(
  () => props.forcedCheck,
  (checking, wasChecking) => {
    updateProgressPlayback?.stop()
    if (checking) {
      updateGaugePhase.value = 'checking'
      lastRenderedProgress = -1
      renderProgress(0, true)
      if (reducedMotion.value) return
      updateProgressPlayback = animate(0, 92, {
        duration: 8,
        ease: [0.16, 1, 0.3, 1],
        onUpdate: (latest) => renderProgress(latest),
      })
      return
    }

    if (!wasChecking) return
    const phase: UpdateGaugePhase = props.checkFailed ? 'error' : 'result'
    if (reducedMotion.value) {
      renderProgress(100, true)
      settleUpdateGauge(phase)
      return
    }
    updateProgressPlayback = animate(updateCheckProgress.value, 100, {
      duration: 0.24,
      ease: [0.16, 1, 0.3, 1],
      onUpdate: (latest) => renderProgress(latest),
      onComplete: () => settleUpdateGauge(phase),
    })
  },
)

watch(
  [
    () => props.loaded,
    () => props.updates.total,
    () => props.updates.security,
    () => props.updates.kernel,
  ],
  ([loaded]) => {
    if (!loaded || props.forcedCheck || updateGaugePhase.value === 'checking') {
      if (!loaded && !props.forcedCheck) updateGaugePhase.value = 'idle'
      return
    }
    settleUpdateGauge(props.checkFailed ? 'error' : 'result')
  },
  { immediate: true },
)

onBeforeUnmount(() => updateProgressPlayback?.stop())
</script>

<template>
  <div class="card dashboard-updates-card">
    <div class="card-header">
      <span class="card-title">Updates do Sistema</span>
      <span class="pill pill-info dashboard-apt-pill">APT</span>
    </div>
    <div class="card-body dashboard-updates-body">
      <div class="dashboard-updates-gauge-wrap">
        <div class="dashboard-updates-gauge">
          <svg viewBox="0 0 100 100">
            <defs>
              <linearGradient
                id="update-grad"
                x1="0%"
                x2="100%"
                y1="0%"
                y2="0%"
              >
                <stop offset="0%" stop-color="var(--chart-primary)"></stop>
                <stop offset="100%" stop-color="var(--theme-accent-soft)"></stop>
              </linearGradient>
            </defs>
            <circle
              cx="50"
              cy="50"
              r="44"
              fill="transparent"
              stroke="var(--bg4)"
              stroke-width="6"
            ></circle>
            <Motion
              as="circle"
              cx="50"
              cy="50"
              r="44"
              fill="transparent"
              stroke="var(--chart-primary)"
              stroke-opacity="0.28"
              stroke-width="8"
              :initial="{ scale: 1 }"
              :animate="updateGaugePhase === 'idle' && displayedUpdatesLoaded
                ? { scale: [1, 1.025, 1], strokeWidth: [8, 9.5, 8] }
                : { scale: 1, strokeWidth: 8 }"
              :transition="updateGaugePhase === 'idle' && displayedUpdatesLoaded
                ? { duration: 3.2, repeat: Infinity, ease: 'easeInOut' }
                : { duration: 0.24 }"
            ></Motion>
            <Motion
              as="circle"
              id="upd-circle"
              cx="50"
              cy="50"
              r="44"
              fill="transparent"
              stroke="var(--chart-primary)"
              stroke-linecap="round"
              stroke-width="6"
              :initial="{ rotate: 0 }"
              :animate="{
                rotate: forcedCheck ? 360 : 0,
                stroke: updateGaugeStroke,
                strokeDasharray: updateGaugeDash,
              }"
              :transition="forcedCheck
                ? {
                    rotate: { duration: 0.86, repeat: Infinity, ease: 'linear' },
                    stroke: { duration: 0.24 },
                    strokeDasharray: { duration: 0.24 },
                  }
                : {
                    rotate: { duration: 0.28, ease: [0.16, 1, 0.3, 1] },
                    stroke: { duration: 0.32 },
                    strokeDasharray: { duration: 0.32 },
                  }"
            ></Motion>
          </svg>
          <div class="dashboard-updates-count">
            <AnimatePresence mode="wait">
              <Motion
                v-if="updateGaugePhase === 'checking'"
                key="checking"
                class="dashboard-update-progress"
                :initial="{ y: 4, scale: 0.98 }"
                :animate="{ y: 0, scale: 1 }"
                :exit="{ y: -4, scale: 0.98 }"
                :transition="{ duration: 0.18 }"
              >
                <strong>{{ updateCheckProgress }}%</strong>
                <span>Verificando…</span>
              </Motion>
              <Motion
                v-else-if="updateGaugePhase === 'error'"
                key="error"
                class="dashboard-update-progress is-error"
                :initial="{ scale: 1.16 }"
                :animate="{ scale: 1 }"
                :transition="{ type: 'spring', stiffness: 430, damping: 24 }"
              >
                <strong>!</strong>
                <span>Falha</span>
              </Motion>
              <Motion
                v-else
                :key="updateGaugeResultKey"
                class="dashboard-update-result"
                :initial="{ scale: 1.2 }"
                :animate="{ scale: 1 }"
                :transition="{ type: 'spring', stiffness: 430, damping: 22, mass: 0.5 }"
              >
                <DashboardAnimatedValue
                  id="upd-total"
                  :value="displayedUpdatesLoaded ? displayedUpdates.total : '—'"
                />
                <span>Updates</span>
              </Motion>
            </AnimatePresence>
          </div>
        </div>
      </div>

      <div class="dashboard-updates-summary">
        <div>
          <span>Segurança</span>
          <DashboardAnimatedValue
            id="upd-sec"
            :value="displayedUpdatesLoaded ? displayedUpdates.security : '—'"
            suffix=" CRÍTICOS"
          />
        </div>
        <div>
          <span>Correções</span>
          <DashboardAnimatedValue
            id="upd-norm"
            :value="displayedUpdatesLoaded ? updatesNormalCount : '—'"
            suffix=" PENDENTES"
          />
        </div>
        <div>
          <span>Kernel</span>
          <AnimatePresence mode="wait">
            <Motion
              id="upd-kernel"
              :key="displayedUpdates.kernel"
              as="span"
              :initial="{ y: 3 }"
              :animate="{ y: 0 }"
              :exit="{ y: -3 }"
            >
              {{ displayedUpdates.kernel || '—' }}
            </Motion>
          </AnimatePresence>
        </div>
      </div>

      <div class="dashboard-update-actions">
        <DashboardMotionButton
          id="btn-check-updates"
          type="button"
          class="dashboard-update-button dashboard-update-button-primary"
          :disabled="loading"
          strong
          @click="emit('check')"
        >
          <Motion
            v-if="forcedCheck"
            as="span"
            class="dashboard-update-spinner"
            aria-hidden="true"
            :animate="{ rotate: 360 }"
            :transition="{ duration: 0.72, repeat: Infinity, ease: 'linear' }"
          ></Motion>
          {{ checkLabel }}
        </DashboardMotionButton>
        <DashboardMotionButton
          id="btn-view-updates"
          type="button"
          class="dashboard-update-button dashboard-update-button-secondary"
          @click="emit('open')"
        >
          Ver Updates
        </DashboardMotionButton>
      </div>
      <AnimatePresence>
        <Motion
          v-if="error"
          class="dashboard-updates-error"
          role="alert"
          :initial="{ y: 4 }"
          :animate="{ y: 0 }"
          :exit="{ y: -4 }"
        >
          {{ error }}
        </Motion>
      </AnimatePresence>
    </div>
  </div>
</template>
