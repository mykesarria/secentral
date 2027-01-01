<script setup lang="ts">
import './tetragon.css'
</script>

<template>
  <div
    class="nav-item-slim tetragon-nav-item"
    data-page="tetragon"
    title="Tetragon eBPF"
  >
    <i data-lucide="scan-line"></i>
    <span class="nav-label">Tetragon</span>
    <span
      class="status-indicator tetragon-nav-status"
      aria-label="Módulo não instalado"
    ></span>
  </div>
</template>
