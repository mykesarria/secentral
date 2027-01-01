<script setup lang="ts">
import { Motion } from 'motion-v'
import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { useNat } from './useNat'
import type { NatProtocol } from './types'

const protocolOptions = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
] satisfies readonly UiSelectOption[]

const {
  pageRoot,
  ruleNameInput,
  rules,
  runtime,
  loading,
  hasLoaded,
  loadError,
  modalOpen,
  saveBusy,
  formError,
  form,
  activeLabel,
  disabledLabel,
  protocolSummary,
  toastVisible,
  toastMessage,
  toastType,
  confirmOpen,
  confirmTitle,
  confirmMessage,
  confirmLabel,
  cancelLabel,
  confirmTone,
  acceptConfirmation,
  cancelConfirmation,
  loadRules,
  openModal,
  closeModal,
  submitRule,
  toggleRule,
  removeRule,
  isRuleBusy,
} = useNat()

function setProtocol(value: UiSelectValue) {
  form.protocol = value as NatProtocol
}
</script>

<template>
  <div
    id="page-nat"
    ref="pageRoot"
    class="page"
    data-native-view="nat"
  >
    <Motion
      :initial="{ opacity: 0, y: 10 }"
      :animate="{ opacity: 1, y: 0 }"
      :transition="{ duration: 0.25, delay: 0.05 }"
      class="stats-strip nat-stats-strip"
    >
      <div class="stat-cell">
        <div class="stat-label">Port Forwards Ativos</div>
        <div id="nat-active" class="stat-val">{{ activeLabel }}</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Desabilitados</div>
        <div id="nat-disabled" class="stat-val">{{ disabledLabel }}</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Protocolos em uso</div>
        <div id="nat-protos" class="stat-val">{{ protocolSummary }}</div>
      </div>
    </Motion>

    <div
      v-if="runtime.mode === 'host' || runtime.warning || (hasLoaded && !runtime.synchronized)"
      class="nat-runtime-notice"
      role="status"
    >
      <strong>{{ runtime.mode === 'host' ? 'NAT Port Forward indisponível em Host' : runtime.synchronized ? 'NAT' : 'NAT não sincronizado' }}</strong>
      <span>
        {{ runtime.warning || (runtime.mode === 'host'
          ? 'Use o modo Gateway para redirecionar portas WAN→LAN. NAT permanece IPv4 nesta versão.'
          : `Desejado ${runtime.enabled_rules} · aplicado ${runtime.applied_rules}`) }}
      </span>
    </div>

    <div class="toolbar nat-toolbar">
      <button
        type="button"
        class="btn btn-primary"
        :disabled="runtime.mode === 'host'"
        :title="runtime.mode === 'host' ? 'Disponível apenas no modo Gateway' : undefined"
        @click="openModal"
      >
        + Novo Port Forward
      </button>
      <button
        type="button"
        class="btn btn-ghost"
        :disabled="loading"
        @click="loadRules"
      >
        {{ loading ? 'Atualizando…' : 'Atualizar' }}
      </button>
    </div>

    <div v-if="loadError" class="nat-load-error" role="alert">
      <span>{{ loadError }}</span>
      <button type="button" class="btn btn-ghost" @click="loadRules">
        Tentar novamente
      </button>
    </div>

    <div v-if="loading && rules.length === 0" class="nat-loading">
      Carregando regras de Port Forward…
    </div>

    <div
      id="nat-empty"
      v-show="!loading && !loadError && rules.length === 0"
      class="nat-empty"
    >
      <svg
        xmlns="http://www.w3.org/2000/svg"
        width="48"
        height="48"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1"
        stroke-linecap="round"
        stroke-linejoin="round"
        class="nat-empty-icon"
        aria-hidden="true"
      >
        <path d="M8 3H2v6"></path>
        <path d="M2 3l7 7"></path>
        <path d="M16 21h6v-6"></path>
        <path d="M22 21l-7-7"></path>
      </svg>
      <div class="nat-empty-title">Nenhuma regra de Port Forward</div>
      <div class="nat-empty-description">
        Clique em "Novo Port Forward" para redirecionar uma porta externa para
        um servidor interno.
      </div>
    </div>

    <div v-show="rules.length > 0" class="card nat-table-card">
      <div class="nat-table-wrap">
      <table id="nat-table" class="tbl nat-table">
        <thead>
          <tr>
            <th class="nat-active-heading">Ativo</th>
            <th>Nome</th>
            <th>Proto</th>
            <th>Porta WAN</th>
            <th class="nat-arrow-heading">→</th>
            <th>IP Interno</th>
            <th>Porta LAN</th>
            <th class="nat-actions-heading"></th>
          </tr>
        </thead>
        <TransitionGroup id="nat-body" name="secentral-list" tag="tbody">
          <tr
            v-for="(rule, index) in rules"
            :key="rule.id"
            :class="{
              'nat-row-alt': index % 2 !== 0,
              'nat-row-muted': !rule.enabled,
            }"
          >
            <td class="nat-toggle-cell">
              <UiSwitch
                :checked="rule.enabled"
                :disabled="isRuleBusy(rule.id)"
                :aria-label="
                  `${rule.enabled ? 'Desabilitar' : 'Habilitar'} ${rule.name}`
                "
                @toggle="toggleRule(rule)"
              />
            </td>
            <td>
              <div class="nat-rule-name">{{ rule.name }}</div>
              <div class="nat-rule-interface">{{ rule.interface }}</div>
            </td>
            <td>
              <span class="proto">{{ rule.protocol.toUpperCase() }}</span>
            </td>
            <td>
              <span class="num nat-port">:{{ rule.ext_port }}</span>
            </td>
            <td class="nat-arrow">→</td>
            <td>
              <span class="num nat-address">{{ rule.int_ip }}</span>
            </td>
            <td>
              <span class="num nat-port">:{{ rule.int_port }}</span>
            </td>
            <td class="nat-actions-cell">
              <button
                type="button"
                class="btn btn-danger nat-icon-button"
                :disabled="isRuleBusy(rule.id)"
                title="Excluir regra NAT"
                :aria-label="`Excluir ${rule.name}`"
                @click="removeRule(rule)"
              >
                <svg
                  xmlns="http://www.w3.org/2000/svg"
                  width="12"
                  height="12"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  aria-hidden="true"
                >
                  <polyline points="3 6 5 6 21 6"></polyline>
                  <path
                    d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"
                  ></path>
                </svg>
              </button>
            </td>
          </tr>
        </TransitionGroup>
      </table>
    </div>
  </div>

    <div
      id="nat-modal"
      :class="['nat-modal-bg', { show: modalOpen }]"
      :data-busy="saveBusy ? 'true' : 'false'"
      role="dialog"
      aria-modal="true"
      aria-labelledby="nat-modal-title"
      tabindex="-1"
      @click.self="closeModal"
      @keydown.esc="closeModal"
    >
      <form class="nat-modal" @submit.prevent="submitRule">
        <div id="nat-modal-title" class="nat-modal-title">
          <svg
            xmlns="http://www.w3.org/2000/svg"
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            aria-hidden="true"
          >
            <path d="M8 3H2v6"></path>
            <path d="M2 3l7 7"></path>
            <path d="M16 21h6v-6"></path>
            <path d="M22 21l-7-7"></path>
          </svg>
          Novo Port Forward (NAT)
        </div>

        <div class="nat-form-grid">
          <div>
            <label class="nat-form-label" for="nat-name">Nome da regra</label>
            <input
              id="nat-name"
              ref="ruleNameInput"
              v-model="form.name"
              class="input"
              type="text"
              placeholder="Ex: Camera DVR Sala"
            />
          </div>

          <div class="nat-form-row">
            <div>
              <label class="nat-form-label" for="nat-proto">Protocolo</label>
              <UiSelect
                id="nat-proto"
                :model-value="form.protocol"
                :options="protocolOptions"
                aria-label="Protocolo do Port Forward"
                @update:model-value="setProtocol"
              />
            </div>
            <div>
              <label class="nat-form-label" for="nat-iface">
                Interface WAN
              </label>
              <input
                id="nat-iface"
                v-model="form.interfaceName"
                class="input"
                type="text"
                placeholder="eth0"
              />
            </div>
          </div>

          <div class="nat-form-row">
            <div>
              <label class="nat-form-label" for="nat-ext">
                Porta Externa (WAN)
              </label>
              <input
                id="nat-ext"
                v-model="form.externalPort"
                class="input nat-mono-input"
                type="text"
                placeholder="8080"
              />
            </div>
            <div>
              <label class="nat-form-label" for="nat-int-port">
                Porta Interna (LAN)
              </label>
              <input
                id="nat-int-port"
                v-model="form.internalPort"
                class="input nat-mono-input"
                type="text"
                placeholder="80"
              />
            </div>
          </div>

          <div>
            <label class="nat-form-label" for="nat-int-ip">
              IP Interno (destino na LAN)
            </label>
            <input
              id="nat-int-ip"
              v-model="form.internalIP"
              class="input nat-mono-input"
              type="text"
              placeholder="192.168.1.50"
            />
            <div class="nat-form-hint">
              Use IP fixo. Nunca aponte NAT para um IP obtido via DHCP.
            </div>
          </div>

          <div
            id="nat-form-error"
            v-show="formError"
            class="nat-form-error"
            role="alert"
          >
            {{ formError }}
          </div>
        </div>

        <div class="nat-modal-footer">
          <button
            type="button"
            class="btn btn-ghost"
            :disabled="saveBusy"
            @click="closeModal"
          >
            Cancelar
          </button>
          <button type="submit" class="btn btn-primary" :disabled="saveBusy">
            {{ saveBusy ? 'Salvando…' : 'Salvar Port Forward' }}
          </button>
        </div>
      </form>
    </div>

    <div
      :class="['toast', 'nat-toast', toastType, { show: toastVisible }]"
      role="status"
      aria-live="polite"
    >
      {{ toastMessage }}
    </div>

    <UiConfirmDialog
      id="nat-confirm-dialog"
      :open="confirmOpen"
      :title="confirmTitle"
      :message="confirmMessage"
      :confirm-label="confirmLabel"
      :cancel-label="cancelLabel"
      :tone="confirmTone"
      @confirm="acceptConfirmation"
      @cancel="cancelConfirmation"
    />
  </div>
</template>

<style scoped src="./nat.css"></style>
