<script setup lang="ts">
import { useDhcp } from './useDhcp'
import './dhcp.css'

const { search, visibleLeases } = useDhcp()
</script>

<template>
  <div
    id="page-dhcp"
    class="page"
    data-native-view="dhcp"
    data-feature-status="mockup"
  >
    <div class="stats-strip">
      <div class="stat-cell">
        <div class="stat-label">Leases ativos</div>
        <div class="stat-val">12</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">IPs disponíveis</div>
        <div class="stat-val">238</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Pool</div>
        <div class="stat-val dhcp-pool">192.168.1.10–250</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Gateway anunciado</div>
        <div class="stat-val dhcp-gateway">192.168.1.1</div>
      </div>
    </div>

    <div class="toolbar">
      <button type="button" class="btn">+ Reserva estática</button>
      <input
        v-model="search"
        type="search"
        class="toolbar-search"
        placeholder="Filtrar por hostname, IP, MAC…"
        aria-label="Filtrar leases DHCP"
      />
    </div>

    <div class="card card-body-0 dhcp-table-wrap">
      <table class="tbl dhcp-table">
        <thead>
          <tr>
            <th>Hostname</th>
            <th>IP</th>
            <th>MAC</th>
            <th>Expira em</th>
            <th>Tipo</th>
            <th class="dhcp-action-heading"></th>
          </tr>
        </thead>
        <tbody id="dhcp-body">
          <tr v-for="lease in visibleLeases" :key="lease.mac">
            <td class="dhcp-hostname">{{ lease.hostname }}</td>
            <td><span class="num dhcp-ip">{{ lease.ip }}</span></td>
            <td><span class="num dhcp-mac">{{ lease.mac }}</span></td>
            <td>
              <span
                :class="[
                  'num',
                  lease.expiresIn === '∞'
                    ? 'dhcp-never-expires'
                    : 'dhcp-expires',
                ]"
              >
                {{ lease.expiresIn }}
              </span>
            </td>
            <td>
              <span v-if="lease.static" class="lease-static">
                estático
              </span>
              <span v-else class="dhcp-dynamic">dinâmico</span>
            </td>
            <td>
              <button type="button" class="btn btn-ghost dhcp-reserve">
                reservar
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
