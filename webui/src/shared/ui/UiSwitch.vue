<script setup lang="ts">
withDefaults(
  defineProps<{
    id?: string
    checked: boolean
    disabled?: boolean
    ariaLabel: string
  }>(),
  {
    id: '',
    disabled: false,
  },
)

const emit = defineEmits<{
  toggle: [checked: boolean]
}>()
</script>

<template>
  <button
    :id="id || undefined"
    type="button"
    class="ui-switch"
    role="switch"
    :class="{ 'is-checked': checked }"
    :aria-checked="checked"
    :aria-label="ariaLabel"
    :disabled="disabled"
    @click="emit('toggle', !checked)"
  >
    <span aria-hidden="true"></span>
  </button>
</template>

<style scoped>
.ui-switch {
  position: relative; display: inline-flex; flex: 0 0 34px; align-items: center;
  width: 34px; height: 19px; margin: 0; padding: 0; overflow: hidden;
  appearance: none; cursor: pointer; border: 1px solid var(--line-strong);
  border-radius: 999px; outline: none;
  background: linear-gradient(180deg, rgba(28,40,64,.82), rgba(15,22,35,.94));
  box-shadow: inset 0 1px 3px rgba(0,0,0,.25), 0 1px 0 rgba(255,255,255,.015);
  transition: border-color var(--motion-fast), background var(--motion-fast), box-shadow var(--motion-fast), transform var(--motion-fast);
}
.ui-switch span {
  position: absolute; top: 2px; left: 2px; width: 13px; height: 13px;
  border-radius: 50%; background: #91a3bc;
  box-shadow: 0 2px 5px rgba(0,0,0,.42), inset 0 1px 0 rgba(255,255,255,.28);
  transform: translateX(0);
  transition: transform var(--motion-normal), background var(--motion-fast), box-shadow var(--motion-fast);
}
.ui-switch:hover:not(:disabled) { border-color: rgba(96,165,250,.46); transform: translateY(-1px); }
.ui-switch.is-checked {
  border-color: rgba(34,197,94,.52);
  background: linear-gradient(180deg, rgba(34,197,94,.3), rgba(20,83,45,.36));
  box-shadow: inset 0 1px 2px rgba(0,0,0,.16), 0 0 14px rgba(34,197,94,.1);
}
.ui-switch.is-checked span { background: #f5fff8; transform: translateX(15px); box-shadow: 0 2px 5px rgba(0,0,0,.36), 0 0 7px rgba(34,197,94,.28); }
.ui-switch:active:not(:disabled) { transform: scale(.96); }
.ui-switch:focus-visible { border-color: var(--blue3); box-shadow: 0 0 0 3px rgba(59,130,246,.15); }
.ui-switch:disabled { cursor: not-allowed; filter: saturate(.55); opacity: .45; transform: none; }
</style>
