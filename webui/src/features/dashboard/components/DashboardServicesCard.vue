<script setup lang="ts">
import type { ServiceHealthMap } from '../types'
import DashboardServiceRow from './DashboardServiceRow.vue'

defineProps<{
  services: ServiceHealthMap
  memoryTotalMB: number
}>()
</script>

<template>
  <div class="card dashboard-services-card">
    <div class="card-header">
      <span class="card-title">Serviços do Sistema</span>
      <span class="dashboard-service-count">{{ Object.keys(services).length }} monitorados</span>
    </div>
    <div class="card-body dashboard-services-body">
      <div class="dashboard-services-list">
        <DashboardServiceRow
          label="secentral-manager"
          :service="services.manager"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-manager"
          pill-id="health-pill-manager"
          cpu-value-id="health-cpu-val-manager"
          cpu-bar-id="health-cpu-bar-manager"
          memory-value-id="health-mem-val-manager"
          memory-bar-id="health-mem-bar-manager"
        />
        <DashboardServiceRow
          label="secentral-netdaemon"
          :service="services.daemon"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-daemon"
          pill-id="health-pill-daemon"
          cpu-value-id="health-cpu-val-daemon"
          cpu-bar-id="health-cpu-bar-daemon"
          memory-value-id="health-mem-val-daemon"
          memory-bar-id="health-mem-bar-daemon"
        />
        <DashboardServiceRow
          label="nftables"
          :service="services.nftables"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-nftables"
          pill-id="health-pill-nftables"
          cpu-value-id="health-cpu-val-nftables"
          cpu-bar-id="health-cpu-bar-nftables"
          memory-value-id="health-mem-val-nftables"
          memory-bar-id="health-mem-bar-nftables"
        />
        <DashboardServiceRow
          label="Unbound DNS"
          :service="services.unbound"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-unbound"
          pill-id="health-pill-unbound"
          cpu-value-id="health-cpu-val-unbound"
          cpu-bar-id="health-cpu-bar-unbound"
          memory-value-id="health-mem-val-unbound"
          memory-bar-id="health-mem-bar-unbound"
        />
        <DashboardServiceRow
          label="Suricata IPS"
          :service="services.suricata"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-suricata"
          pill-id="health-pill-suricata"
          cpu-value-id="health-cpu-val-suricata"
          cpu-bar-id="health-cpu-bar-suricata"
          memory-value-id="health-mem-val-suricata"
          memory-bar-id="health-mem-bar-suricata"
        />
        <DashboardServiceRow
          label="DHCP"
          :service="services.dhcp"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-dhcp"
          pill-id="health-pill-dhcp"
          cpu-value-id="health-cpu-val-dhcp"
          cpu-bar-id="health-cpu-bar-dhcp"
          memory-value-id="health-mem-val-dhcp"
          memory-bar-id="health-mem-bar-dhcp"
        />
        <DashboardServiceRow
          label="Networking"
          :service="services.networking"
          :memory-total-mb="memoryTotalMb"
          dot-id="health-dot-networking"
          pill-id="health-pill-networking"
          cpu-value-id="health-cpu-val-networking"
          cpu-bar-id="health-cpu-bar-networking"
          memory-value-id="health-mem-val-networking"
          memory-bar-id="health-mem-bar-networking"
        />
      </div>
    </div>
  </div>
</template>
