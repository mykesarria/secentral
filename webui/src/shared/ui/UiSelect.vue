<script setup lang="ts">
import {
  computed,
  nextTick,
  onBeforeUnmount,
  ref,
  useId,
  watch,
} from 'vue'

import { positionFloatingPanel } from './floating'
import type { UiSelectOption, UiSelectValue } from './select'

const props = withDefaults(
  defineProps<{
    id?: string
    modelValue: UiSelectValue
    options: readonly UiSelectOption[]
    ariaLabel?: string
    disabled?: boolean
    compact?: boolean
  }>(),
  {
    id: '',
    ariaLabel: '',
    disabled: false,
    compact: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: UiSelectValue]
}>()

const root = ref<HTMLElement | null>(null)
const trigger = ref<HTMLButtonElement | null>(null)
const panel = ref<HTMLElement | null>(null)
const open = ref(false)
const positioned = ref(false)
const activeIndex = ref(-1)
const floatingStyle = ref<Record<string, string>>({})
const generatedID = `ui-select-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`
const controlID = computed(() => props.id || generatedID)

const selectedIndex = computed(() =>
  props.options.findIndex((option) => option.value === props.modelValue),
)
const selectedOption = computed(() =>
  selectedIndex.value >= 0 ? props.options[selectedIndex.value] : undefined,
)
const listboxID = computed(() => `${controlID.value}-listbox`)
const activeOptionID = computed(() =>
  activeIndex.value >= 0
    ? `${controlID.value}-option-${activeIndex.value}`
    : undefined,
)

function enabledIndex(start: number, direction: 1 | -1): number {
  if (!props.options.length) return -1
  let index = start
  for (let attempts = 0; attempts < props.options.length; attempts += 1) {
    index = (index + direction + props.options.length) % props.options.length
    if (!props.options[index]?.disabled) return index
  }
  return -1
}

function firstEnabledIndex(): number {
  return props.options.findIndex((option) => !option.disabled)
}

function lastEnabledIndex(): number {
  for (let index = props.options.length - 1; index >= 0; index -= 1) {
    if (!props.options[index]?.disabled) return index
  }
  return -1
}

function syncActiveIndex() {
  if (selectedIndex.value >= 0 && !props.options[selectedIndex.value]?.disabled) {
    activeIndex.value = selectedIndex.value
    return
  }
  activeIndex.value = firstEnabledIndex()
}

async function updatePosition() {
  if (!open.value) return
  await nextTick()
  // The panel is rendered inside a <Teleport> — the ref is populated on the
  // tick *after* the v-if condition becomes true. A second nextTick guarantees
  // the element exists in the DOM before we measure and position it.
  await nextTick()
  if (!trigger.value || !panel.value) return
  const position = positionFloatingPanel(trigger.value, panel.value, {
    preferredMaxHeight: 300,
  })
  floatingStyle.value = {
    left: `${position.left}px`,
    top: `${position.top}px`,
    width: `${position.width}px`,
    maxHeight: `${position.maxHeight}px`,
  }
  positioned.value = true
}

function openPanel() {
  if (props.disabled || open.value) return
  syncActiveIndex()
  if (trigger.value) {
    const r = trigger.value.getBoundingClientRect()
    const viewportWidth = document.documentElement.clientWidth
    const viewportHeight = document.documentElement.clientHeight
    const width = Math.min(Math.max(r.width, 140), viewportWidth - 16)
    const left = Math.min(Math.max(8, r.left), Math.max(8, viewportWidth - width - 8))
    const availableBelow = viewportHeight - r.bottom - 14
    const availableAbove = r.top - 14
    const placement = availableBelow < 160 && availableAbove > availableBelow ? 'top' : 'bottom'
    const top = placement === 'bottom' ? r.bottom + 6 : Math.max(8, r.top - 6 - Math.min(260, availableAbove))
    const maxHeight = Math.max(120, Math.min(300, placement === 'bottom' ? availableBelow : availableAbove))
    floatingStyle.value = {
      left: `${left}px`,
      top: `${top}px`,
      width: `${width}px`,
      maxHeight: `${maxHeight}px`,
    }
  }
  open.value = true
  positioned.value = true
  bindFloatingListeners()
  void updatePosition()
}

function closePanel(restoreFocus = false) {
  if (!open.value) return
  open.value = false
  positioned.value = false
  unbindFloatingListeners()
  if (restoreFocus) void nextTick(() => trigger.value?.focus())
}

function togglePanel() {
  if (open.value) closePanel()
  else openPanel()
}

function selectOption(option: UiSelectOption, index: number) {
  if (option.disabled) return
  activeIndex.value = index
  if (option.value !== props.modelValue) {
    emit('update:modelValue', option.value)
  }
  closePanel(true)
}

function moveActive(direction: 1 | -1) {
  if (!open.value) openPanel()
  const start =
    activeIndex.value >= 0
      ? activeIndex.value
      : direction === 1
        ? -1
        : 0
  activeIndex.value = enabledIndex(start, direction)
  void nextTick(() => {
    document
      .getElementById(`${controlID.value}-option-${activeIndex.value}`)
      ?.scrollIntoView({ block: 'nearest' })
  })
}

function onTriggerKeydown(event: KeyboardEvent) {
  switch (event.key) {
    case 'ArrowDown':
      event.preventDefault()
      moveActive(1)
      break
    case 'ArrowUp':
      event.preventDefault()
      moveActive(-1)
      break
    case 'Home':
      if (!open.value) return
      event.preventDefault()
      activeIndex.value = firstEnabledIndex()
      break
    case 'End':
      if (!open.value) return
      event.preventDefault()
      activeIndex.value = lastEnabledIndex()
      break
    case 'Enter':
    case ' ':
      event.preventDefault()
      if (!open.value) {
        openPanel()
      } else if (activeIndex.value >= 0) {
        const option = props.options[activeIndex.value]
        if (option) selectOption(option, activeIndex.value)
      }
      break
    case 'Escape':
      if (!open.value) return
      event.preventDefault()
      event.stopPropagation()
      closePanel(true)
      break
    case 'Tab':
      closePanel()
      break
  }
}

function onDocumentPointerDown(event: PointerEvent) {
  const target = event.target
  if (!(target instanceof Node)) return
  if (root.value?.contains(target) || panel.value?.contains(target)) return
  closePanel()
}

function bindFloatingListeners() {
  document.addEventListener('pointerdown', onDocumentPointerDown, true)
  window.addEventListener('resize', updatePosition)
  window.addEventListener('scroll', updatePosition, true)
}

function unbindFloatingListeners() {
  document.removeEventListener('pointerdown', onDocumentPointerDown, true)
  window.removeEventListener('resize', updatePosition)
  window.removeEventListener('scroll', updatePosition, true)
}

watch(
  () => props.modelValue,
  () => {
    if (open.value) syncActiveIndex()
  },
)

watch(
  () => props.disabled,
  (disabled) => {
    if (disabled) closePanel()
  },
)

onBeforeUnmount(unbindFloatingListeners)
</script>

<template>
  <div
    ref="root"
    :class="['ui-select', { 'ui-select-compact': compact }]"
  >
    <button
      :id="controlID"
      ref="trigger"
      type="button"
      class="ui-select-trigger"
      :class="{ 'is-open': open }"
      :disabled="disabled"
      :aria-label="ariaLabel || undefined"
      aria-haspopup="listbox"
      :aria-expanded="open"
      :aria-controls="listboxID"
      :aria-activedescendant="open ? activeOptionID : undefined"
      @click="togglePanel"
      @keydown="onTriggerKeydown"
    >
      <span class="ui-select-value">
        {{ selectedOption?.label || 'Selecione' }}
      </span>
      <svg
        class="ui-select-chevron"
        :class="{ 'is-open': open }"
        viewBox="0 0 16 16"
        aria-hidden="true"
      >
        <path d="m4 6 4 4 4-4"></path>
      </svg>
    </button>

    <Teleport to="body">
      <div
        v-if="open"
        :id="listboxID"
        ref="panel"
        class="ui-select-menu"
        :class="{ 'is-positioned': positioned }"
        :style="floatingStyle"
        role="listbox"
        :aria-label="ariaLabel || undefined"
      >
        <button
          v-for="(option, index) in options"
          :id="`${controlID}-option-${index}`"
          :key="`${String(option.value)}-${index}`"
          type="button"
          class="ui-select-option"
          :class="{
            'is-active': index === activeIndex,
            'is-selected': option.value === modelValue,
          }"
          role="option"
          tabindex="-1"
          :disabled="option.disabled"
          :aria-selected="option.value === modelValue"
          @mouseenter="activeIndex = index"
          @mousedown.prevent
          @click="selectOption(option, index)"
        >
          <span class="ui-select-option-copy">
            <span class="ui-select-option-label">{{ option.label }}</span>
            <span
              v-if="option.description"
              class="ui-select-option-description"
            >
              {{ option.description }}
            </span>
          </span>
          <svg
            v-if="option.value === modelValue"
            class="ui-select-check"
            viewBox="0 0 16 16"
            aria-hidden="true"
          >
            <path d="m3.5 8.5 3 3 6-7"></path>
          </svg>
        </button>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.ui-select { display: block; min-width: 0; }
.ui-select-trigger {
  width: 100%; height: 32px; display: flex; align-items: center;
  justify-content: space-between; gap: 8px; padding: 5px 9px;
  appearance: none; border: 1px solid var(--line-default);
  border-radius: var(--radius-control);
  background: linear-gradient(180deg, rgba(22,31,48,.88), rgba(15,22,35,.92));
  box-shadow: inset 0 1px 2px rgba(0,0,0,.17), 0 1px 0 rgba(255,255,255,.012);
  color: var(--text1); font: 12px/1 var(--font-ui); text-align: left;
  cursor: pointer; outline: none;
  transition: border-color var(--motion-fast), background var(--motion-fast),
    box-shadow var(--motion-fast), transform var(--motion-fast);
}
.ui-select-trigger:hover:not(:disabled) {
  border-color: rgba(96,165,250,.25);
  background: linear-gradient(180deg, rgba(28,40,64,.92), rgba(17,25,40,.94));
}
.ui-select-trigger:focus-visible,
.ui-select-trigger.is-open {
  border-color: rgba(96,165,250,.5);
  box-shadow: 0 0 0 3px rgba(59,130,246,.09), inset 0 1px 2px rgba(0,0,0,.14);
}
.ui-select-trigger.is-open { transform: translateY(-1px); }
.ui-select-trigger:disabled { cursor: not-allowed; opacity: .48; }
.ui-select-value { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ui-select-chevron {
  width: 13px; height: 13px; flex: 0 0 13px; fill: none;
  stroke: var(--text3); stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round;
  transition: transform var(--motion-normal), stroke var(--motion-fast);
}
.ui-select-trigger:hover .ui-select-chevron,
.ui-select-trigger.is-open .ui-select-chevron { stroke: var(--blue5); }
.ui-select-chevron.is-open { transform: rotate(180deg); }
.ui-select-compact .ui-select-trigger { height: 28px; padding: 3px 7px; font-size: 11px; }
</style>

<!-- Menu panel is Teleported to <body> — must use a NON-scoped block so that
     Vue's scoped attribute hash is NOT required on the floating element. -->
<style>
.ui-select-menu {
  position: fixed; top: 0; left: 0; z-index: 1800; padding: 5px; overflow-y: auto; visibility: hidden;
  border: 1px solid rgba(96,165,250,.24); border-radius: var(--radius-control);
  background: radial-gradient(circle at 90% -20%, rgba(59,130,246,.1), transparent 42%), rgba(8,13,23,.985);
  box-shadow: var(--shadow-surface-raised), 0 0 28px rgba(59,130,246,.055);
  backdrop-filter: blur(14px) saturate(1.08);
  transform-origin: top center;
}
.ui-select-menu.is-positioned { visibility: visible; animation: ui-select-in var(--motion-normal) both; }
.ui-select-option {
  width: 100%; min-height: 32px; display: flex; align-items: center;
  justify-content: space-between; gap: 10px; padding: 7px 9px;
  border: 1px solid transparent; border-radius: 5px; background: transparent;
  color: var(--text2); font-family: var(--font-ui); text-align: left; cursor: pointer; outline: none;
  transition: color var(--motion-fast), border-color var(--motion-fast), background var(--motion-fast), transform var(--motion-fast);
}
.ui-select-option:hover,
.ui-select-option.is-active {
  border-color: rgba(96,165,250,.1); background: rgba(59,130,246,.065);
  color: var(--text1); transform: translateX(1px);
}
.ui-select-option.is-selected {
  border-color: rgba(59,130,246,.18); background: rgba(59,130,246,.105); color: var(--blue5);
}
.ui-select-option:disabled { cursor: not-allowed; opacity: .42; transform: none; }
.ui-select-option-copy { min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.ui-select-option-label { font-size: 11.5px; line-height: 1.25; }
.ui-select-option-description { color: var(--text3); font-size: 9.5px; line-height: 1.3; }
.ui-select-check { width: 14px; height: 14px; flex: 0 0 14px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
@keyframes ui-select-in { from { opacity: 0; transform: translateY(-4px) scale(.99); } to { opacity: 1; transform: none; } }
@media (prefers-reduced-motion: reduce) { .ui-select-menu.is-positioned { animation: none; } }
</style>
