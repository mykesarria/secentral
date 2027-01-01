<script setup lang="ts">
import type { ServiceHealth } from '../types'

const props = defineProps<{
  label: string
  service: ServiceHealth
  memoryTotalMB: number
  dotId: string
  pillId: string
  cpuValueId: string
  cpuBarId: string
  memoryValueId: string
  memoryBarId: string
}>()

const dotClass = () => ({
  'dashboard-service-online': props.service.reported && props.service.active,
  'dashboard-service-offline': props.service.reported && !props.service.active,
  'dashboard-service-unknown': !props.service.reported,
})

const pillClass = () => ({
  'dashboard-service-pill-offline': props.service.reported && !props.service.active,
  'dashboard-service-pill-unknown': !props.service.reported,
})

function pidLabel(): string {
  if (!props.service.reported) return 'Sem dados'
  if (!props.service.active) return 'Offline'
  return props.service.pid > 0 ? `PID: ${props.service.pid}` : 'Ativo'
}

function cpuLabel(): string {
  if (!props.service.reported) return '—'
  return props.service.active ? `${props.service.cpuPercent.toFixed(1)}%` : '0%'
}

function cpuScale(): number {
  return (props.service.reported && props.service.active
    ? Math.min(100, props.service.cpuPercent)
    : 0) / 100
}

function memoryLabel(): string {
  if (!props.service.reported) return '—'
  return props.service.active ? `${props.service.memoryMB.toFixed(0)}MB` : '0MB'
}

function memoryScale(): number {
  if (!props.service.reported || !props.service.active) return 0
  const total = props.memoryTotalMb || 1024
  return Math.min(1, props.service.memoryMB / total)
}
</script>

<template>
  <div class="svc-block">
    <div class="svc-row dashboard-service-header">
      <div class="svc-left dashboard-service-left">
        <span :id="dotId" :class="['nav-dot', dotClass()]"></span>
        <span class="svc-name dashboard-service-name">{{ label }}</span>
      </div>
      <span
        :id="pillId"
        :class="['num', 'dashboard-service-pill', pillClass()]"
      >
        {{ pidLabel() }}
      </span>
    </div>
    <div class="dashboard-service-metrics">
      <div>
        <div class="dashboard-service-metric-label">
          <span class="mlabel">Uso de CPU</span>
          <span :id="cpuValueId" class="num">{{ cpuLabel() }}</span>
        </div>
        <div class="sys-stat-bar-bg dashboard-service-bar">
          <div
            :id="cpuBarId"
            class="sys-stat-bar dashboard-service-cpu-bar dashboard-telemetry-bar"
            :style="{ transform: `scaleX(${cpuScale()})` }"
          ></div>
        </div>
      </div>
      <div>
        <div class="dashboard-service-metric-label">
          <span class="mlabel">Memória RSS</span>
          <span :id="memoryValueId" class="num">{{ memoryLabel() }}</span>
        </div>
        <div class="sys-stat-bar-bg dashboard-service-bar">
          <div
            :id="memoryBarId"
            class="sys-stat-bar dashboard-service-memory-bar dashboard-telemetry-bar"
            :style="{ transform: `scaleX(${memoryScale()})` }"
          ></div>
        </div>
      </div>
    </div>
  </div>
</template>
