<script setup lang="ts">
import { useInterfaces } from './useInterfaces'
import './interfaces.css'

const { interfaces } = useInterfaces()
</script>

<template>
  <div
    id="page-interfaces"
    class="page"
    data-native-view="interfaces"
    data-feature-status="partial"
  >
    <div class="toolbar">
      <button type="button" class="btn">+ Adicionar VLAN</button>
      <button type="button" class="btn btn-ghost">
        Detectar interfaces
      </button>
    </div>

    <div id="iface-cards" class="interfaces-list">
      <div
        v-for="networkInterface in interfaces"
        :key="networkInterface.name"
        class="card"
      >
        <div class="card-header">
          <div class="interfaces-heading">
            <span
              :class="[
                'nav-dot',
                { red: networkInterface.status !== 'up' },
              ]"
            ></span>
            <span class="num interfaces-name">
              {{ networkInterface.name }}
            </span>
            <span
              :class="[
                'pill',
                networkInterface.type === 'WAN'
                  ? 'pill-warn'
                  : networkInterface.type === 'LAN'
                    ? 'pill-info'
                    : 'pill-gray',
              ]"
            >
              {{ networkInterface.type }}
            </span>
          </div>
          <div class="interfaces-actions">
            <button type="button" class="btn btn-ghost">Editar</button>
            <button type="button" class="btn btn-ghost">
              Renew DHCP
            </button>
          </div>
        </div>
        <div class="card-body interfaces-details">
          <div>
            <div class="interfaces-label">IP / Máscara</div>
            <span class="num interfaces-primary">
              {{ networkInterface.ip }}
            </span>
          </div>
          <div>
            <div class="interfaces-label">MAC</div>
            <span class="num interfaces-mac">
              {{ networkInterface.mac }}
            </span>
          </div>
          <div>
            <div class="interfaces-label">Velocidade</div>
            <span class="num">{{ networkInterface.speed }}</span>
          </div>
          <div>
            <div class="interfaces-label">Modo</div>
            <span class="num">{{ networkInterface.mode }}</span>
          </div>
          <div>
            <div class="interfaces-label">RX total</div>
            <span class="num interfaces-rx">
              {{ networkInterface.rx }}
            </span>
          </div>
          <div>
            <div class="interfaces-label">TX total</div>
            <span class="num interfaces-tx">
              {{ networkInterface.tx }}
            </span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
