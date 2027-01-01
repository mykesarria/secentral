<script setup lang="ts">
import {
  routeEntries,
  routeKindClass,
} from './routes.mock'
import './routes.css'
</script>

<template>
  <div
    id="page-routes"
    class="page"
    data-native-view="routes"
    data-feature-status="mockup"
  >
    <div class="stats-strip">
      <div class="stat-cell">
        <div class="stat-label">Rotas estáticas</div>
        <div class="stat-val">3</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Rota default</div>
        <div class="stat-val routes-default-gateway">203.0.113.1</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Rotas kernel</div>
        <div class="stat-val">8</div>
      </div>
    </div>

    <div class="toolbar">
      <button type="button" class="btn">+ Nova rota</button>
    </div>

    <div class="card card-body-0 routes-table-wrap">
      <table class="tbl routes-table">
        <thead>
          <tr>
            <th>Destino</th>
            <th>Gateway</th>
            <th>Interface</th>
            <th>Métrica</th>
            <th>Tipo</th>
            <th class="routes-action-heading"></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="route in routeEntries" :key="route.id">
            <td><span class="num">{{ route.destination }}</span></td>
            <td>
              <span
                :class="[
                  'num',
                  { 'routes-gateway': route.gateway !== 'link' },
                ]"
              >
                {{ route.gateway }}
              </span>
            </td>
            <td><span class="proto">{{ route.networkInterface }}</span></td>
            <td><span class="num">{{ route.metric }}</span></td>
            <td>
              <span :class="['pill', routeKindClass[route.kind]]">
                {{ route.kind }}
              </span>
            </td>
            <td>
              <button
                v-if="route.removable"
                type="button"
                class="btn btn-ghost routes-remove"
              >
                remover
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
