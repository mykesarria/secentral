<script setup lang="ts">
import { Motion } from 'motion-v'

withDefaults(defineProps<{
  disabled?: boolean
  strong?: boolean
}>(), {
  disabled: false,
  strong: false,
})
</script>

<template>
  <Motion
    as="button"
    :disabled="disabled"
    :while-hover="disabled ? {} : {
      y: -1,
      scale: strong ? 1.012 : 1.006,
      filter: strong ? 'brightness(1.1)' : 'brightness(1.06)',
    }"
    :while-press="disabled ? {} : { y: 0, scale: 0.985 }"
    :transition="{ type: 'spring', stiffness: 420, damping: 28, mass: 0.42 }"
  >
    <slot></slot>
  </Motion>
</template>
