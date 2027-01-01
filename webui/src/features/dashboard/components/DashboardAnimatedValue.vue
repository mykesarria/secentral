<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(defineProps<{
  value: string | number
  suffix?: string
}>(), {
  suffix: '',
})

function formatNumeric(value: number): string {
  if (!Number.isFinite(value)) return '—'
  return Number.isInteger(value)
    ? value.toLocaleString('pt-BR')
    : value.toLocaleString('pt-BR', { maximumFractionDigits: 2 })
}

const displayValue = computed(() => {
  const base = typeof props.value === 'number'
    ? formatNumeric(props.value)
    : String(props.value)
  return `${base}${props.suffix}`
})
</script>

<template>
  <span>{{ displayValue }}</span>
</template>
