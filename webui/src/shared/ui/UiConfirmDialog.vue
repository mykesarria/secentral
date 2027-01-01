<script setup lang="ts">
import {
  nextTick,
  onBeforeUnmount,
  ref,
  watch,
} from 'vue'

import type { ConfirmDialogTone } from './useConfirmDialog'

const props = withDefaults(
  defineProps<{
    id: string
    open: boolean
    title: string
    message: string
    confirmLabel?: string
    cancelLabel?: string
    tone?: ConfirmDialogTone
  }>(),
  {
    confirmLabel: 'Confirmar',
    cancelLabel: 'Cancelar',
    tone: 'default',
  },
)

const emit = defineEmits<{
  confirm: []
  cancel: []
}>()

const panel = ref<HTMLElement | null>(null)
const cancelButton = ref<HTMLButtonElement | null>(null)
let previouslyFocused: HTMLElement | null = null
let previousBodyOverflow = ''

function cancel() {
  emit('cancel')
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    event.preventDefault()
    cancel()
    return
  }
  if (event.key !== 'Tab' || !panel.value) return

  const focusable = [
    ...panel.value.querySelectorAll<HTMLElement>(
      'button:not(:disabled), [href], input:not(:disabled), [tabindex]:not([tabindex="-1"])',
    ),
  ]
  if (!focusable.length) return

  const first = focusable[0]
  const last = focusable[focusable.length - 1]
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault()
    last?.focus()
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault()
    first?.focus()
  }
}

watch(
  () => props.open,
  async (open) => {
    if (open) {
      previouslyFocused =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null
      previousBodyOverflow = document.body.style.overflow
      document.body.style.overflow = 'hidden'
      await nextTick()
      cancelButton.value?.focus()
      return
    }

    document.body.style.overflow = previousBodyOverflow
    previouslyFocused?.focus()
    previouslyFocused = null
  },
)

onBeforeUnmount(() => {
  document.body.style.overflow = previousBodyOverflow
})
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="ui-confirm-backdrop"
      role="presentation"
      @pointerdown.self="cancel"
    >
      <section
        :id="id"
        ref="panel"
        :class="['ui-confirm', `ui-confirm-${tone}`]"
        role="alertdialog"
        aria-modal="true"
        :aria-labelledby="`${id}-title`"
        :aria-describedby="`${id}-message`"
        tabindex="-1"
        @keydown="onKeydown"
      >
        <div class="ui-confirm-accent" aria-hidden="true"></div>
        <div class="ui-confirm-copy">
          <h2 :id="`${id}-title`">{{ title }}</h2>
          <p :id="`${id}-message`">{{ message }}</p>
        </div>
        <div class="ui-confirm-actions">
          <button
            ref="cancelButton"
            type="button"
            class="ui-confirm-button ui-confirm-cancel"
            @click="cancel"
          >
            {{ cancelLabel }}
          </button>
          <button
            type="button"
            class="ui-confirm-button ui-confirm-accept"
            @click="emit('confirm')"
          >
            {{ confirmLabel }}
          </button>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.ui-confirm-backdrop {
  position: fixed; inset: 0; z-index: 1400; display: grid; place-items: center; padding: 18px;
  background: rgba(2,6,14,.78); backdrop-filter: blur(7px) saturate(.9);
  animation: ui-confirm-backdrop-in var(--motion-normal) both;
}
.ui-confirm {
  position: relative; width: min(430px,100%); overflow: hidden;
  border: 1px solid rgba(96,165,250,.25); border-radius: var(--radius-panel);
  background: radial-gradient(circle at 88% -18%, rgba(59,130,246,.1), transparent 42%), var(--surface-overlay);
  box-shadow: var(--shadow-surface-raised), 0 0 36px rgba(59,130,246,.055); color: var(--text1);
  animation: ui-confirm-in var(--motion-slow) both;
}
.ui-confirm-accent { height: 2px; background: linear-gradient(90deg,var(--blue3),var(--cyan3)); box-shadow: 0 0 12px rgba(59,130,246,.3); }
.ui-confirm-warning .ui-confirm-accent { background: linear-gradient(90deg,var(--amber3),#fbbf24); box-shadow: var(--glow-amber); }
.ui-confirm-danger .ui-confirm-accent { background: linear-gradient(90deg,var(--red3),#fb7185); box-shadow: var(--glow-red); }
.ui-confirm-copy { padding: 19px 19px 15px; }
.ui-confirm-copy h2 { margin: 0 0 8px; color: var(--text0); font: 600 14px/1.35 var(--font-ui); }
.ui-confirm-copy p { margin: 0; color: var(--text2); font: 11.5px/1.58 var(--font-ui); }
.ui-confirm-actions { display: flex; justify-content: flex-end; gap: 8px; padding: 12px 18px; border-top: 1px solid var(--line-subtle); background: rgba(255,255,255,.012); }
.ui-confirm-button { min-width: 88px; min-height: 31px; padding: 6px 11px; border: 1px solid var(--line-default); border-radius: var(--radius-control); font: 550 11px var(--font-ui); cursor: pointer; outline: none; transition: border-color var(--motion-fast), background var(--motion-fast), box-shadow var(--motion-fast), transform var(--motion-fast); }
.ui-confirm-button:hover { transform: translateY(-1px); }
.ui-confirm-button:active { transform: none; }
.ui-confirm-button:focus-visible { border-color: rgba(96,165,250,.5); box-shadow: 0 0 0 3px rgba(59,130,246,.1); }
.ui-confirm-cancel { background: rgba(255,255,255,.018); color: var(--text2); }
.ui-confirm-cancel:hover { background: rgba(59,130,246,.055); color: var(--text1); }
.ui-confirm-accept { border-color: rgba(59,130,246,.35); background: linear-gradient(180deg,rgba(59,130,246,.19),rgba(27,27,83,.42)); color: var(--blue5); box-shadow: var(--shadow-control); }
.ui-confirm-accept:hover { border-color: rgba(96,165,250,.48); background: linear-gradient(180deg,rgba(59,130,246,.27),rgba(27,27,83,.56)); box-shadow: var(--shadow-control-hover); }
.ui-confirm-warning .ui-confirm-accept { border-color: rgba(245,158,11,.38); background: rgba(245,158,11,.13); color: var(--amber4); }
.ui-confirm-danger .ui-confirm-accept { border-color: rgba(239,68,68,.38); background: rgba(239,68,68,.13); color: #fb7185; }
@keyframes ui-confirm-backdrop-in { from { opacity: 0; } to { opacity: 1; } }
@keyframes ui-confirm-in { from { opacity: 0; transform: translateY(8px) scale(.985); } to { opacity: 1; transform: none; } }
@media (prefers-reduced-motion: reduce) { .ui-confirm-backdrop,.ui-confirm { animation: none; } }
</style>
