<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { AnimatePresence, Motion } from 'motion-v'

import type { SystemUpdatePackage } from '../types'
import DashboardMotionButton from './DashboardMotionButton.vue'

const props = defineProps<{
  open: boolean
  packages: SystemUpdatePackage[]
  loaded: boolean
  error: string
}>()

const emit = defineEmits<{
  close: []
}>()

const modalRoot = ref<HTMLElement | null>(null)
let previousFocus: HTMLElement | null = null

function bindModalRoot(value: unknown) {
  if (value instanceof HTMLElement) {
    modalRoot.value = value
    return
  }
  const element = (value as { $el?: unknown } | null)?.$el
  modalRoot.value = element instanceof HTMLElement ? element : null
}

watch(
  () => props.open,
  async (open) => {
    if (open) {
      previousFocus =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null
      await nextTick()
      modalRoot.value?.focus()
      return
    }
    previousFocus?.focus()
    previousFocus = null
  },
)
</script>

<template>
  <AnimatePresence>
    <Motion
      v-if="open"
      id="updates-modal"
      :ref="bindModalRoot"
      as="div"
      class="modal-overlay"
      tabindex="-1"
      role="dialog"
      aria-modal="true"
      aria-labelledby="dashboard-updates-title"
      :initial="{ opacity: 0 }"
      :animate="{ opacity: 1 }"
      :exit="{ opacity: 0 }"
      :transition="{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }"
      @click.self="emit('close')"
      @keydown.esc="emit('close')"
    >
      <Motion
        as="div"
        class="modal-content"
        :initial="{ opacity: 0, y: 12, scale: 0.99 }"
        :animate="{ opacity: 1, y: 0, scale: 1 }"
        :exit="{ opacity: 0, y: 8, scale: 0.995 }"
        :transition="{ type: 'spring', stiffness: 340, damping: 30, mass: 0.62 }"
      >
      <div class="modal-header">
        <div id="dashboard-updates-title" class="modal-title">
          Atualizações Disponíveis
        </div>
        <DashboardMotionButton
          type="button"
          class="modal-close"
          aria-label="Fechar"
          @click="emit('close')"
        >
          &times;
        </DashboardMotionButton>
      </div>
      <div id="updates-list" class="modal-body">
        <div
          v-if="error"
          class="dashboard-updates-modal-error"
          role="alert"
        >
          {{ error }}
        </div>
        <template v-if="packages.length">
          <div
            v-for="item in packages"
            :key="`${item.name}:${item.version}:${item.arch}`"
            class="pkg-item"
          >
            <span class="pkg-name">{{ item.name }}</span>
            <span class="pkg-ver">{{ item.version }}</span>
          </div>
        </template>
        <div v-else class="dashboard-updates-empty">
          {{
            loaded
              ? 'Nenhuma atualização pendente.'
              : 'Nenhuma atualização pendente ou dados ainda não carregados.'
          }}
        </div>
      </div>
      </Motion>
    </Motion>
  </AnimatePresence>
</template>
