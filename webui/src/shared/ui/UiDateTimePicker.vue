<script setup lang="ts">
import {
  computed,
  nextTick,
  onBeforeUnmount,
  ref,
  watch,
} from 'vue'

import { positionFloatingPanel } from './floating'

interface CalendarCell {
  key: string
  date: Date
  day: number
  outside: boolean
  selected: boolean
  today: boolean
}

const props = withDefaults(
  defineProps<{
    id: string
    modelValue: string
    ariaLabel?: string
    disabled?: boolean
  }>(),
  {
    ariaLabel: '',
    disabled: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: string]
}>()

const root = ref<HTMLElement | null>(null)
const trigger = ref<HTMLButtonElement | null>(null)
const panel = ref<HTMLElement | null>(null)
const manualInput = ref<HTMLInputElement | null>(null)
const open = ref(false)
const positioned = ref(false)
const floatingStyle = ref<Record<string, string>>({})
const draft = ref(new Date())
const viewYear = ref(draft.value.getFullYear())
const viewMonth = ref(draft.value.getMonth())
const hour = ref(draft.value.getHours())
const minute = ref(draft.value.getMinutes())
const second = ref(draft.value.getSeconds())
const manualValue = ref('')
const manualDirty = ref(false)
const manualError = ref('')

const weekdays = ['SEG', 'TER', 'QUA', 'QUI', 'SEX', 'SÁB', 'DOM']
const titleID = computed(() => `${props.id}-dialog-title`)

function pad(value: number): string {
  return String(value).padStart(2, '0')
}

function validLocalDate(
  year: number,
  month: number,
  day: number,
  hours: number,
  minutes: number,
  seconds: number,
): Date | null {
  const value = new Date(year, month, day, hours, minutes, seconds, 0)
  if (
    value.getFullYear() !== year ||
    value.getMonth() !== month ||
    value.getDate() !== day ||
    value.getHours() !== hours ||
    value.getMinutes() !== minutes ||
    value.getSeconds() !== seconds
  ) {
    return null
  }
  return value
}

function parseModelValue(value: string): Date | null {
  const match = value.match(
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/,
  )
  if (!match) return null
  return validLocalDate(
    Number(match[1]),
    Number(match[2]) - 1,
    Number(match[3]),
    Number(match[4]),
    Number(match[5]),
    Number(match[6] || 0),
  )
}

function parseManualValue(value: string): Date | null {
  const match = value.trim().match(
    /^(\d{1,2})\/(\d{1,2})\/(\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?$/,
  )
  if (!match) return null
  return validLocalDate(
    Number(match[3]),
    Number(match[2]) - 1,
    Number(match[1]),
    Number(match[4]),
    Number(match[5]),
    Number(match[6] || 0),
  )
}

function formatDisplay(value: Date): string {
  return `${pad(value.getDate())}/${pad(value.getMonth() + 1)}/${value.getFullYear()} ${pad(value.getHours())}:${pad(value.getMinutes())}:${pad(value.getSeconds())}`
}

function formatModel(value: Date): string {
  return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}T${pad(value.getHours())}:${pad(value.getMinutes())}:${pad(value.getSeconds())}`
}

function sameDay(left: Date, right: Date): boolean {
  return (
    left.getFullYear() === right.getFullYear() &&
    left.getMonth() === right.getMonth() &&
    left.getDate() === right.getDate()
  )
}

const displayValue = computed(() => {
  const value = parseModelValue(props.modelValue)
  return value ? formatDisplay(value) : 'Selecionar data e hora'
})

const monthLabel = computed(() => {
  const label = new Intl.DateTimeFormat('pt-BR', {
    month: 'long',
    year: 'numeric',
  }).format(new Date(viewYear.value, viewMonth.value, 1))
  return label.charAt(0).toUpperCase() + label.slice(1)
})

const calendarCells = computed<CalendarCell[]>(() => {
  const firstDay = new Date(viewYear.value, viewMonth.value, 1)
  const mondayOffset = (firstDay.getDay() + 6) % 7
  const calendarStart = new Date(
    viewYear.value,
    viewMonth.value,
    1 - mondayOffset,
  )
  const today = new Date()

  return Array.from({ length: 42 }, (_, index) => {
    const date = new Date(
      calendarStart.getFullYear(),
      calendarStart.getMonth(),
      calendarStart.getDate() + index,
    )
    return {
      key: `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`,
      date,
      day: date.getDate(),
      outside: date.getMonth() !== viewMonth.value,
      selected: sameDay(date, draft.value),
      today: sameDay(date, today),
    }
  })
})

function setDraft(value: Date) {
  draft.value = value
  hour.value = value.getHours()
  minute.value = value.getMinutes()
  second.value = value.getSeconds()
  viewYear.value = value.getFullYear()
  viewMonth.value = value.getMonth()
  manualValue.value = formatDisplay(value)
  manualDirty.value = false
  manualError.value = ''
}

function clampInteger(value: unknown, minimum: number, maximum: number): number {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return minimum
  return Math.min(Math.max(Math.trunc(parsed), minimum), maximum)
}

function syncTime() {
  hour.value = clampInteger(hour.value, 0, 23)
  minute.value = clampInteger(minute.value, 0, 59)
  second.value = clampInteger(second.value, 0, 59)
  const value = validLocalDate(
    draft.value.getFullYear(),
    draft.value.getMonth(),
    draft.value.getDate(),
    hour.value,
    minute.value,
    second.value,
  )
  if (value) setDraft(value)
}

function selectDay(cell: CalendarCell) {
  const value = validLocalDate(
    cell.date.getFullYear(),
    cell.date.getMonth(),
    cell.date.getDate(),
    hour.value,
    minute.value,
    second.value,
  )
  if (value) setDraft(value)
}

function shiftMonth(offset: number) {
  const next = new Date(viewYear.value, viewMonth.value + offset, 1)
  viewYear.value = next.getFullYear()
  viewMonth.value = next.getMonth()
}

function selectToday() {
  const today = new Date()
  const value = validLocalDate(
    today.getFullYear(),
    today.getMonth(),
    today.getDate(),
    hour.value,
    minute.value,
    second.value,
  )
  if (value) setDraft(value)
}

function onManualInput(event: Event) {
  manualValue.value = (event.target as HTMLInputElement).value
  manualDirty.value = true
  manualError.value = ''
}

function syncManualToDraft(): boolean {
  if (!manualDirty.value) return true
  const parsed = parseManualValue(manualValue.value)
  if (!parsed) {
    manualError.value = 'Use o formato dd/mm/aaaa hh:mm:ss.'
    return false
  }
  setDraft(parsed)
  return true
}

async function updatePosition() {
  if (!open.value) return
  await nextTick()
  // The panel is rendered inside a <Teleport> — the ref is populated on the
  // tick *after* the v-if condition becomes true.
  await nextTick()
  if (!trigger.value || !panel.value) return
  const position = positionFloatingPanel(trigger.value, panel.value, {
    minWidth: 344,
    preferredMaxHeight: 480,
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
  setDraft(parseModelValue(props.modelValue) || new Date())
  if (trigger.value) {
    const r = trigger.value.getBoundingClientRect()
    const viewportWidth = document.documentElement.clientWidth
    const viewportHeight = document.documentElement.clientHeight
    const width = Math.min(Math.max(r.width, 344), viewportWidth - 16)
    const left = Math.min(Math.max(8, r.left), Math.max(8, viewportWidth - width - 8))
    const availableBelow = viewportHeight - r.bottom - 14
    const availableAbove = r.top - 14
    const placement = availableBelow < 280 && availableAbove > availableBelow ? 'top' : 'bottom'
    const top = placement === 'bottom' ? r.bottom + 6 : Math.max(8, r.top - 6 - Math.min(380, availableAbove))
    const maxHeight = Math.max(120, Math.min(480, placement === 'bottom' ? availableBelow : availableAbove))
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
  void updatePosition().then(() => {
    manualInput.value?.focus()
    manualInput.value?.select()
  })
}

function closePanel(restoreFocus = false) {
  if (!open.value) return
  open.value = false
  positioned.value = false
  manualError.value = ''
  unbindFloatingListeners()
  if (restoreFocus) void nextTick(() => trigger.value?.focus())
}

function applyValue() {
  if (!syncManualToDraft()) {
    manualInput.value?.focus()
    return
  }
  syncTime()
  emit('update:modelValue', formatModel(draft.value))
  closePanel(true)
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
  () => props.disabled,
  (disabled) => {
    if (disabled) closePanel()
  },
)

onBeforeUnmount(unbindFloatingListeners)
</script>

<template>
  <div ref="root" class="ui-datetime">
    <button
      :id="id"
      ref="trigger"
      type="button"
      class="ui-datetime-trigger"
      :class="{ 'is-open': open, 'is-placeholder': !modelValue }"
      :disabled="disabled"
      :aria-label="ariaLabel || undefined"
      aria-haspopup="dialog"
      :aria-expanded="open"
      :aria-controls="`${id}-dialog`"
      @click="open ? closePanel() : openPanel()"
      @keydown.down.prevent="openPanel"
      @keydown.enter.prevent="openPanel"
      @keydown.space.prevent="openPanel"
      @keydown.esc.prevent="closePanel(true)"
    >
      <span class="ui-datetime-value">{{ displayValue }}</span>
      <svg
        class="ui-datetime-icon"
        viewBox="0 0 16 16"
        aria-hidden="true"
      >
        <rect x="2.5" y="3.5" width="11" height="10" rx="1.5"></rect>
        <path d="M5 2v3M11 2v3M2.5 6.5h11"></path>
      </svg>
    </button>

    <Teleport to="body">
      <div
        v-if="open"
        :id="`${id}-dialog`"
        ref="panel"
        class="ui-datetime-panel"
        :class="{ 'is-positioned': positioned }"
        :style="floatingStyle"
        role="dialog"
        :aria-labelledby="titleID"
        @keydown.esc.stop.prevent="closePanel(true)"
      >
        <div class="ui-datetime-panel-heading">
          <div>
            <div :id="titleID" class="ui-datetime-title">
              {{ ariaLabel || 'Selecionar data e hora' }}
            </div>
            <div class="ui-datetime-subtitle">
              Calendário e horário local
            </div>
          </div>
          <button
            type="button"
            class="ui-datetime-close"
            aria-label="Fechar"
            @click="closePanel(true)"
          >
            ×
          </button>
        </div>

        <label class="ui-datetime-manual-group">
          <span>Digitar data e hora</span>
          <input
            ref="manualInput"
            type="text"
            inputmode="numeric"
            autocomplete="off"
            :value="manualValue"
            placeholder="dd/mm/aaaa hh:mm:ss"
            :aria-invalid="Boolean(manualError)"
            @input="onManualInput"
            @keydown.enter.prevent="syncManualToDraft"
          />
        </label>
        <div v-if="manualError" class="ui-datetime-error" role="alert">
          {{ manualError }}
        </div>

        <div class="ui-datetime-calendar-header">
          <button
            type="button"
            class="ui-datetime-nav"
            aria-label="Mês anterior"
            @click="shiftMonth(-1)"
          >
            ‹
          </button>
          <span>{{ monthLabel }}</span>
          <button
            type="button"
            class="ui-datetime-nav"
            aria-label="Próximo mês"
            @click="shiftMonth(1)"
          >
            ›
          </button>
        </div>

        <div class="ui-datetime-weekdays" aria-hidden="true">
          <span v-for="weekday in weekdays" :key="weekday">
            {{ weekday }}
          </span>
        </div>
        <div class="ui-datetime-days" role="grid">
          <button
            v-for="cell in calendarCells"
            :key="cell.key"
            type="button"
            class="ui-datetime-day"
            :class="{
              'is-outside': cell.outside,
              'is-selected': cell.selected,
              'is-today': cell.today,
            }"
            :aria-label="
              new Intl.DateTimeFormat('pt-BR', {
                dateStyle: 'full',
              }).format(cell.date)
            "
            :aria-selected="cell.selected"
            role="gridcell"
            @click="selectDay(cell)"
          >
            {{ cell.day }}
          </button>
        </div>

        <div class="ui-datetime-time-row">
          <label>
            <span>Hora</span>
            <input
              v-model.number="hour"
              type="number"
              min="0"
              max="23"
              inputmode="numeric"
              @change="syncTime"
            />
          </label>
          <span class="ui-datetime-time-separator">:</span>
          <label>
            <span>Min</span>
            <input
              v-model.number="minute"
              type="number"
              min="0"
              max="59"
              inputmode="numeric"
              @change="syncTime"
            />
          </label>
          <span class="ui-datetime-time-separator">:</span>
          <label>
            <span>Seg</span>
            <input
              v-model.number="second"
              type="number"
              min="0"
              max="59"
              inputmode="numeric"
              @change="syncTime"
            />
          </label>
          <button
            type="button"
            class="ui-datetime-today"
            @click="selectToday"
          >
            Hoje
          </button>
        </div>

        <div class="ui-datetime-footer">
          <span>{{ formatDisplay(draft) }}</span>
          <div>
            <button
              type="button"
              class="ui-datetime-button is-ghost"
              @click="closePanel(true)"
            >
              Cancelar
            </button>
            <button
              type="button"
              class="ui-datetime-button"
              @click="applyValue"
            >
              Aplicar
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.ui-datetime {
  display: block;
  min-width: 0;
}

.ui-datetime-trigger {
  width: 100%;
  height: 30px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 9px;
  border: 1px solid var(--border1);
  border-radius: var(--radius-sm);
  background: var(--bg3);
  color: var(--text1);
  font-family: var(--font-mono);
  font-size: 10.5px;
  line-height: 1;
  text-align: left;
  cursor: pointer;
  outline: none;
  transition:
    border-color 0.12s,
    background 0.12s,
    box-shadow 0.12s;
}

.ui-datetime-trigger:hover:not(:disabled) {
  border-color: var(--border2);
  background: var(--bg4);
}

.ui-datetime-trigger:focus-visible,
.ui-datetime-trigger.is-open {
  border-color: var(--border3);
  box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.1);
}

.ui-datetime-trigger.is-placeholder {
  color: var(--text4);
}

.ui-datetime-trigger:disabled {
  cursor: not-allowed;
  opacity: 0.55;
}

.ui-datetime-value {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ui-datetime-icon {
  width: 13px;
  height: 13px;
  flex: 0 0 13px;
  fill: none;
  stroke: var(--text3);
  stroke-width: 1.35;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.ui-datetime-panel {
  position: fixed;
  top: 0;
  left: 0;
  z-index: 1800;
  padding: 12px;
  overflow-y: auto;
  visibility: hidden;
  border: 1px solid var(--border2);
  border-radius: var(--radius-lg);
  background: rgba(15, 22, 35, 0.99);
  color: var(--text1);
  font-family: var(--font-ui);
  box-shadow:
    0 18px 44px rgba(0, 0, 0, 0.46),
    0 0 20px rgba(59, 130, 246, 0.065);
  backdrop-filter: blur(14px);
}

.ui-datetime-panel.is-positioned {
  visibility: visible;
}

.ui-datetime-panel-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 11px;
}

.ui-datetime-title {
  color: var(--text0);
  font-size: 12px;
  font-weight: 600;
}

.ui-datetime-subtitle {
  margin-top: 2px;
  color: var(--text3);
  font-size: 9.5px;
}

.ui-datetime-close,
.ui-datetime-nav {
  border: 0;
  background: transparent;
  color: var(--text3);
  font-family: var(--font-ui);
  cursor: pointer;
  outline: none;
}

.ui-datetime-close {
  width: 24px;
  height: 24px;
  border-radius: 4px;
  font-size: 18px;
  line-height: 20px;
}

.ui-datetime-close:hover,
.ui-datetime-nav:hover {
  background: rgba(59, 130, 246, 0.09);
  color: var(--text1);
}

.ui-datetime-manual-group {
  display: block;
  margin-bottom: 10px;
}

.ui-datetime-manual-group > span,
.ui-datetime-time-row label > span {
  display: block;
  margin-bottom: 4px;
  color: var(--text3);
  font-size: 9px;
  font-weight: 600;
  letter-spacing: 0.045em;
  text-transform: uppercase;
}

.ui-datetime-manual-group input,
.ui-datetime-time-row input {
  width: 100%;
  height: 29px;
  padding: 5px 8px;
  border: 1px solid var(--border1);
  border-radius: var(--radius-sm);
  background: var(--bg3);
  color: var(--text1);
  font-family: var(--font-mono);
  font-size: 10.5px;
  outline: none;
}

.ui-datetime-manual-group input:focus,
.ui-datetime-time-row input:focus {
  border-color: var(--border3);
  box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.09);
}

.ui-datetime-error {
  margin: -4px 0 9px;
  color: var(--red3);
  font-size: 9.5px;
}

.ui-datetime-calendar-header {
  min-height: 30px;
  display: grid;
  grid-template-columns: 30px 1fr 30px;
  align-items: center;
  margin-bottom: 4px;
  color: var(--text1);
  font-size: 11px;
  font-weight: 600;
  text-align: center;
}

.ui-datetime-nav {
  width: 28px;
  height: 28px;
  border-radius: 4px;
  font-size: 20px;
  line-height: 1;
}

.ui-datetime-weekdays,
.ui-datetime-days {
  display: grid;
  grid-template-columns: repeat(7, minmax(0, 1fr));
  gap: 2px;
}

.ui-datetime-weekdays {
  margin-bottom: 3px;
}

.ui-datetime-weekdays span {
  color: var(--text4);
  font-size: 8px;
  font-weight: 700;
  line-height: 20px;
  text-align: center;
}

.ui-datetime-day {
  height: 28px;
  padding: 0;
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--text2);
  font-family: var(--font-mono);
  font-size: 10px;
  cursor: pointer;
  outline: none;
}

.ui-datetime-day:hover,
.ui-datetime-day:focus-visible {
  background: rgba(59, 130, 246, 0.1);
  color: var(--text1);
}

.ui-datetime-day.is-outside {
  color: var(--text4);
}

.ui-datetime-day.is-today {
  box-shadow: inset 0 0 0 1px var(--border2);
  color: var(--blue4);
}

.ui-datetime-day.is-selected {
  background: rgba(37, 99, 235, 0.75);
  color: #fff;
  box-shadow: 0 0 10px rgba(59, 130, 246, 0.2);
}

.ui-datetime-time-row {
  display: grid;
  grid-template-columns: 58px 8px 58px 8px 58px 1fr;
  align-items: end;
  gap: 5px;
  margin-top: 11px;
  padding-top: 10px;
  border-top: 1px solid var(--border0);
}

.ui-datetime-time-separator {
  padding-bottom: 7px;
  color: var(--text3);
  font-family: var(--font-mono);
  text-align: center;
}

.ui-datetime-today {
  justify-self: end;
  min-height: 29px;
  padding: 5px 9px;
  border: 1px solid var(--border1);
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text2);
  font-family: var(--font-ui);
  font-size: 10px;
  cursor: pointer;
}

.ui-datetime-today:hover {
  background: rgba(59, 130, 246, 0.08);
  color: var(--blue4);
}

.ui-datetime-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-top: 11px;
  padding-top: 10px;
  border-top: 1px solid var(--border0);
}

.ui-datetime-footer > span {
  color: var(--text3);
  font-family: var(--font-mono);
  font-size: 9px;
}

.ui-datetime-footer > div {
  display: flex;
  gap: 6px;
}

.ui-datetime-button {
  min-height: 29px;
  padding: 5px 10px;
  border: 1px solid var(--border2);
  border-radius: var(--radius-sm);
  background: rgba(27, 27, 83, 0.5);
  color: var(--blue4);
  font-family: var(--font-ui);
  font-size: 10.5px;
  font-weight: 500;
  cursor: pointer;
}

.ui-datetime-button:hover {
  border-color: var(--border3);
  background: rgba(27, 27, 83, 0.72);
}

.ui-datetime-button.is-ghost {
  border-color: var(--border1);
  background: transparent;
  color: var(--text2);
}

@media (max-width: 430px) {
  .ui-datetime-time-row {
    grid-template-columns: 1fr 8px 1fr 8px 1fr;
  }

  .ui-datetime-today {
    grid-column: 1/-1;
    justify-self: stretch;
  }

  .ui-datetime-footer {
    align-items: stretch;
    flex-direction: column;
  }

  .ui-datetime-footer > div {
    justify-content: flex-end;
  }
}


/* SECENTRAL visual polish */
.ui-datetime-trigger {
  height: 32px;
  border-color: var(--line-default);
  border-radius: var(--radius-control);
  background: linear-gradient(180deg, rgba(22,31,48,.88), rgba(15,22,35,.92));
  box-shadow: inset 0 1px 2px rgba(0,0,0,.17), 0 1px 0 rgba(255,255,255,.012);
  transition: border-color var(--motion-fast), background var(--motion-fast), box-shadow var(--motion-fast), transform var(--motion-fast);
}
.ui-datetime-trigger:hover:not(:disabled) { border-color: rgba(96,165,250,.25); background: linear-gradient(180deg,rgba(28,40,64,.92),rgba(17,25,40,.94)); }
.ui-datetime-trigger:focus-visible,
.ui-datetime-trigger.is-open { border-color: rgba(96,165,250,.5); box-shadow: 0 0 0 3px rgba(59,130,246,.09), inset 0 1px 2px rgba(0,0,0,.14); }
.ui-datetime-trigger.is-open { transform: translateY(-1px); }
.ui-datetime-panel {
  border-color: rgba(96,165,250,.24);
  border-radius: var(--radius-panel);
  background: radial-gradient(circle at 90% -18%,rgba(59,130,246,.1),transparent 40%),rgba(8,13,23,.99);
  box-shadow: var(--shadow-surface-raised), 0 0 30px rgba(59,130,246,.055);
}
.ui-datetime-panel.is-positioned { animation: ui-datetime-in var(--motion-normal) both; }
.ui-datetime-close,.ui-datetime-nav,.ui-datetime-day,.ui-datetime-today,.ui-datetime-button { transition: color var(--motion-fast),border-color var(--motion-fast),background var(--motion-fast),box-shadow var(--motion-fast),transform var(--motion-fast); }
.ui-datetime-close:hover,.ui-datetime-nav:hover,.ui-datetime-day:hover,.ui-datetime-today:hover,.ui-datetime-button:hover { transform: translateY(-1px); }
.ui-datetime-manual-group input,.ui-datetime-time-row input { border-color: var(--line-default); border-radius: var(--radius-control); background: linear-gradient(180deg,rgba(22,31,48,.88),rgba(15,22,35,.92)); }
.ui-datetime-day.is-selected { background: linear-gradient(145deg,#2563eb,#1d4ed8); box-shadow: 0 0 14px rgba(59,130,246,.23); }
.ui-datetime-button { border-radius: var(--radius-control); background: linear-gradient(180deg,rgba(59,130,246,.18),rgba(27,27,83,.42)); box-shadow: var(--shadow-control); }
@keyframes ui-datetime-in { from { opacity:0; transform:translateY(-4px) scale(.99); } to { opacity:1; transform:none; } }
@media (prefers-reduced-motion: reduce) { .ui-datetime-panel.is-positioned { animation:none; } }
</style>
