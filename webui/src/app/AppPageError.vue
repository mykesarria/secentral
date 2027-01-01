<script setup lang="ts">
defineProps<{ error?: Error }>()

function reload() {
  window.location.reload()
}
</script>

<template>
  <div class="page active app-page-state" role="alert">
    <div class="app-page-state-card app-page-error-card">
      <i data-lucide="triangle-alert" aria-hidden="true"></i>
      <div class="app-page-state-copy">
        <strong>Não foi possível carregar esta tela</strong>
        <span>{{ error?.message || 'O módulo não respondeu dentro do tempo esperado.' }}</span>
      </div>
      <button class="btn btn-primary" type="button" @click="reload">
        <i data-lucide="refresh-cw" aria-hidden="true"></i>
        Recarregar
      </button>
    </div>
  </div>
</template>
