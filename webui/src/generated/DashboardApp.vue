<script setup lang="ts">
import LegacyOverlays from '@/generated/layout/LegacyOverlays.vue'
import AppSidebar from '@/generated/layout/AppSidebar.vue'
import LegacyTopbar from '@/generated/layout/LegacyTopbar.vue'

import DashboardView from '@/features/dashboard/DashboardView.vue'
import FirewallView from '@/features/firewall/FirewallView.vue'
import NatView from '@/features/nat/NatView.vue'
import IdsIpsView from '@/features/ids-ips/IdsIpsView.vue'
import TetragonView from '@/features/tetragon/TetragonView.vue'
import ConnectionsView from '@/features/connections/ConnectionsView.vue'
import NetworkView from '@/features/network/NetworkView.vue'
import DnsView from '@/features/dns/DnsView.vue'
import SettingsView from '@/features/settings/SettingsView.vue'
import LogsView from '@/features/logs/LogsView.vue'
</script>

<template>
  <div class="app">
    <AppSidebar />
    <div class="main">
      <LegacyTopbar />
      <DashboardView />
      <FirewallView />
      <NatView />
      <IdsIpsView />
      <TetragonView />
      <ConnectionsView />
      <NetworkView />
      <DnsView />
      <SettingsView />
      <LogsView />
    </div>
  </div>
  <LegacyOverlays />
</template>
