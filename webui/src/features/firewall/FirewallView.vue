<script setup lang="ts">
import { ref } from 'vue'
import { Motion } from 'motion-v'

import IpBlocklistsPanel from '@/features/blocklists/IpBlocklistsPanel.vue'
import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { useFirewall } from './useFirewall'
import type {
  FirewallAction,
  FirewallFamily,
  FirewallProtocol,
} from './types'

const familyOptions = [
  { value: 'any', label: 'IPv4 + IPv6' },
  { value: 'ipv4', label: 'Somente IPv4' },
  { value: 'ipv6', label: 'Somente IPv6' },
] satisfies readonly UiSelectOption[]

const protocolOptions = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp/udp', label: 'TCP + UDP' },
  { value: 'icmp', label: 'ICMP / ICMPv6' },
  { value: 'any', label: 'Qualquer protocolo' },
] satisfies readonly UiSelectOption[]

const actionOptions = [
  { value: 'pass', label: 'PASS' },
  { value: 'drop', label: 'DROP' },
  { value: 'reject', label: 'REJECT' },
] satisfies readonly UiSelectOption[]

const activeSection = ref<'rules' | 'blocklists'>('rules')

const {
  pageRoot,
  ruleNameInput,
  activeChain,
  searchQuery,
  loading,
  loadError,
  applyBusy,
  form,
  modalOpen,
  saveBusy,
  formError,
  activeCount,
  disabledCount,
  configuredCount,
  runtimeLoading,
  runtimeError,
  runtimeStatus,
  runtimeState,
  runtimeStateLabel,
  runtimeModeLabel,
  runtimeVersionLabel,
  lastAppliedLabel,
  runtimeSynchronized,
  visibleRules,
  policy,
  modalTitle,
  selectChain,
  openRuleModal,
  editRule,
  closeRuleModal,
  saveRule,
  toggleRule,
  removeRule,
  applyRules,
  loadRules,
  isRuleBusy,
  isProtectedSystemRule,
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
} = useFirewall()

function setProtocol(value: UiSelectValue) {
  form.protocol = value as FirewallProtocol
}

function setFamily(value: UiSelectValue) {
  form.family = value as FirewallFamily
}

function setAction(value: UiSelectValue) {
  form.action = value as FirewallAction
}
</script>

<template>
  <div
    id="page-firewall"
    ref="pageRoot"
    class="page"
    data-native-view="firewall"
  >
    <div
      class="tabs fw-section-tabs"
      role="tablist"
      aria-label="Seções do firewall"
    >
      <button
        type="button"
        :class="[
          'tab',
          'fw-section-tab',
          { active: activeSection === 'rules' },
        ]"
        role="tab"
        :aria-selected="activeSection === 'rules'"
        aria-controls="firewall-rules-panel"
        @click="activeSection = 'rules'"
      >
        Regras
      </button>
      <button
        type="button"
        :class="[
          'tab',
          'fw-section-tab',
          { active: activeSection === 'blocklists' },
        ]"
        role="tab"
        :aria-selected="activeSection === 'blocklists'"
        aria-controls="firewall-blocklists-panel"
        @click="activeSection = 'blocklists'"
      >
        Blocklists IP
      </button>
    </div>

    <Motion
      :initial="{ opacity: 0, y: 8 }"
      :animate="{ opacity: 1, y: 0 }"
      :transition="{ duration: 0.22 }"
      class="fw-actionbar"
    >
      <div class="fw-service-summary">
        <span :class="['fw-live-dot', runtimeState]" aria-hidden="true"></span>
        <div class="fw-service-copy">
          <span class="fw-eyebrow">MOTOR DE FILTRAGEM · ESTADO DO KERNEL</span>
          <strong>
            nftables
            <span class="fw-version">{{ runtimeVersionLabel }}</span>
          </strong>
          <span class="fw-service-description">
            Tabela {{ runtimeStatus.table }} · {{ runtimeStatus.backend }} · modo {{ runtimeModeLabel }}
          </span>
          <div class="fw-runtime-meta" aria-label="Resumo do runtime do firewall">
            <span>
              <small>Políticas aplicadas</small>
              <strong class="num">{{ runtimeStatus.applied_policies }}</strong>
            </span>
            <span>
              <small>Última aplicação</small>
              <strong>{{ lastAppliedLabel }}</strong>
            </span>
            <span :class="['fw-sync-state', { 'is-synced': runtimeSynchronized }]">
              {{
                runtimeState === 'safe_mode'
                  ? 'Recuperação ativa · políticas suspensas'
                  : runtimeSynchronized
                    ? 'Política sincronizada'
                    : 'Sincronização não confirmada'
              }}
            </span>
          </div>
        </div>
      </div>
      <div class="fw-action-buttons">
        <span
          :class="[
            'pill',
            runtimeState === 'active'
              ? 'pill-ok'
              : runtimeState === 'safe_mode'
                ? 'pill-warn'
              : runtimeState === 'inactive'
                ? 'pill-warn'
                : 'pill-err',
          ]"
          role="status"
        >
          {{ runtimeStateLabel }}
        </span>
        <button
          type="button"
          class="btn btn-ghost"
          :disabled="loading || runtimeLoading"
          @click="loadRules"
        >
          {{ loading || runtimeLoading ? 'Lendo…' : 'Atualizar' }}
        </button>
        <button
          type="button"
          class="btn btn-primary"
          :disabled="applyBusy"
          @click="applyRules"
        >
          {{ applyBusy ? 'Aplicando…' : 'Aplicar nftables' }}
        </button>
      </div>
    </Motion>

    <div v-if="runtimeError" class="fw-runtime-warning" role="alert">
      <span>{{ runtimeError }}</span>
      <button type="button" class="btn btn-ghost" @click="loadRules">
        Verificar novamente
      </button>
    </div>

    <section
      id="firewall-rules-panel"
      v-show="activeSection === 'rules'"
      role="tabpanel"
    >
      <Motion
        :initial="{ opacity: 0, y: 10 }"
        :animate="{ opacity: 1, y: 0 }"
        :transition="{ duration: 0.25, delay: 0.05 }"
        class="stats-strip fw-stats-strip"
      >
        <div class="stat-cell">
          <div class="stat-label">Regras configuradas</div>
          <div id="fw-configured" class="stat-val">{{ configuredCount }}</div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Regras ativas</div>
          <div id="fw-active" class="stat-val ok">{{ activeCount }}</div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Desabilitadas</div>
          <div id="fw-disabled" :class="['stat-val', { warn: disabledCount > 0 }]">
            {{ disabledCount }}
          </div>
        </div>
        <div class="stat-cell">
          <div class="stat-label">Políticas aplicadas</div>
          <div
            id="fw-applied"
            :class="['stat-val', runtimeSynchronized ? 'ok' : runtimeState === 'unknown' ? 'warn' : '']"
          >
            {{ runtimeState === 'unknown' ? '—' : runtimeStatus.applied_policies }}
          </div>
        </div>
        <span id="fw-matches" class="secentral-parity-only" aria-hidden="true">—</span>
        <span id="fw-drops" class="secentral-parity-only" aria-hidden="true">—</span>
      </Motion>

      <div class="tabs fw-chain-tabs" role="tablist" aria-label="Chain do firewall">
      <button
        type="button"
        :class="['tab', 'fw-chain-tab', { active: activeChain === 'input' }]"
        data-chain="input"
        role="tab"
        :aria-selected="activeChain === 'input'"
        @click="selectChain('input')"
      >
        Entrada
      </button>
      <button
        type="button"
        :class="['tab', 'fw-chain-tab', { active: activeChain === 'forward' }]"
        data-chain="forward"
        role="tab"
        :aria-selected="activeChain === 'forward'"
        :disabled="runtimeStatus.mode === 'host'"
        :title="runtimeStatus.mode === 'host' ? 'Encaminhamento disponível apenas no modo Gateway' : undefined"
        @click="selectChain('forward')"
      >
        Encaminhamento
      </button>
      <button
        type="button"
        :class="['tab', 'fw-chain-tab', { active: activeChain === 'output' }]"
        data-chain="output"
        role="tab"
        :aria-selected="activeChain === 'output'"
        @click="selectChain('output')"
      >
        Saída
      </button>
      </div>

      <div class="toolbar fw-toolbar">
      <button type="button" class="btn btn-primary" @click="openRuleModal">
        + Nova regra
      </button>
      <button
        type="button"
        class="btn btn-ghost"
        :disabled="loading"
        @click="loadRules"
      >
        {{ loading ? 'Atualizando…' : 'Atualizar' }}
      </button>
      <button
        type="button"
        class="btn btn-ghost"
        :disabled="applyBusy"
        @click="applyRules"
      >
        {{ applyBusy ? 'Aplicando…' : 'Aplicar agora' }}
      </button>

      <div class="fw-default-policy">
        <span id="fw-policy-label">{{ policy.label }}</span>
        <span
          id="fw-policy-badge"
          :class="['badge', policy.badgeClass]"
        >
          {{ policy.badge }}
        </span>
      </div>

      <input
        id="fw-search"
        v-model="searchQuery"
        type="search"
        class="toolbar-search fw-search"
        placeholder="Filtrar por nome, IP, porta…"
        aria-label="Filtrar regras do firewall"
      />
      </div>

      <div v-if="loadError" class="fw-load-error" role="alert">
      <span>{{ loadError }}</span>
      <button type="button" class="btn btn-ghost" @click="loadRules">
        Tentar novamente
      </button>
      </div>

      <div class="card fw-table-card">
        <div class="fw-table-wrap">
      <table class="tbl fw-table">
        <thead>
          <tr>
            <th class="fw-toggle-heading">Ativa</th>
            <th>Nome / Desc</th>
            <th>Família</th>
            <th>Proto</th>
            <th>Origem</th>
            <th>Destino</th>
            <th>Porta</th>
            <th>Ação</th>
            <th class="fw-actions-heading"></th>
          </tr>
        </thead>
        <TransitionGroup id="fw-body" name="secentral-list" tag="tbody">
          <tr v-if="loading && !visibleRules.length" key="loading">
            <td colspan="9" class="fw-empty-cell">Carregando regras…</td>
          </tr>
          <tr v-else-if="!visibleRules.length" key="empty">
            <td colspan="9" class="fw-empty-cell">
              Nenhuma regra encontrada nesta chain.
            </td>
          </tr>
          <tr
            v-for="(rule, index) in visibleRules"
            :key="rule.id"
            :class="{
              'fw-row-alt': index % 2 !== 0,
              'fw-row-muted': !rule.enabled,
            }"
          >
            <td class="fw-toggle-cell">
              <UiSwitch
                :checked="rule.enabled"
                :disabled="
                  isRuleBusy(rule.id) || isProtectedSystemRule(rule)
                "
                :aria-label="
                  `${rule.enabled ? 'Desabilitar' : 'Habilitar'} ${rule.name}`
                "
                :title="
                  isProtectedSystemRule(rule)
                    ? 'Regra estrutural protegida pelo sistema'
                    : rule.enabled
                      ? 'Desabilitar regra'
                      : 'Habilitar regra'
                "
                @toggle="toggleRule(rule)"
              />
            </td>
            <td>
              <div class="fw-rule-title-row">
                <span
                  v-if="rule.created_by === 'system'"
                  class="badge fw-system-badge"
                  :title="
                    isProtectedSystemRule(rule)
                      ? 'Regra estrutural protegida pelo sistema.'
                      : 'Regra originada do sistema. Pode ser alterada livremente.'
                  "
                >
                  SISTEMA
                </span>
                <div class="fw-rule-name">{{ rule.name }}</div>
              </div>
              <div class="fw-rule-description">{{ rule.description || 'Sem descrição' }}</div>
            </td>
            <td>
              <span class="badge fw-family-badge">
                {{
                  rule.family === 'any'
                    ? 'IPv4 + IPv6'
                    : rule.family.toUpperCase()
                }}
              </span>
            </td>
            <td>
              <span class="proto">{{ (rule.protocol || 'any').toUpperCase() }}</span>
            </td>
            <td><span class="num fw-address">{{ rule.src_addr || 'any' }}</span></td>
            <td><span class="num fw-address">{{ rule.dst_addr || 'any' }}</span></td>
            <td><span class="num fw-address">{{ rule.dst_port || 'any' }}</span></td>
            <td>
              <span :class="['badge', `badge-${rule.action || 'drop'}`]">
                {{ (rule.action || 'drop').toUpperCase() }}
              </span>
            </td>
            <td class="fw-actions-cell">
              <div class="fw-row-actions">
                <button
                  type="button"
                  class="btn btn-ghost fw-icon-button"
                  :disabled="
                    isRuleBusy(rule.id) || isProtectedSystemRule(rule)
                  "
                  title="Editar regra"
                  :aria-label="`Editar ${rule.name}`"
                  @click="editRule(rule)"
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
                    <path d="M12 20h9"></path>
                    <path
                      d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"
                    ></path>
                  </svg>
                </button>
                <button
                  type="button"
                  class="btn btn-danger fw-icon-button"
                  :disabled="
                    isRuleBusy(rule.id) || isProtectedSystemRule(rule)
                  "
                  title="Excluir regra"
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
                    <line x1="10" y1="11" x2="10" y2="17"></line>
                    <line x1="14" y1="11" x2="14" y2="17"></line>
                  </svg>
                </button>
              </div>
            </td>
          </tr>
        </TransitionGroup>
        </table>
      </div>
    </div>
    </section>

    <section
      id="firewall-blocklists-panel"
      v-if="activeSection === 'blocklists'"
      role="tabpanel"
    >
      <IpBlocklistsPanel />
    </section>

    <div
      id="rule-modal"
      :class="['modal-bg', { show: modalOpen }]"
      :data-busy="saveBusy ? 'true' : 'false'"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rule-modal-title"
      tabindex="-1"
      @click.self="closeRuleModal"
      @keydown.esc="closeRuleModal"
    >
      <form class="modal" @submit.prevent="saveRule">
        <div id="rule-modal-title" class="modal-title">
          {{ modalTitle }}
        </div>
        <div class="form-row full">
          <div class="form-group">
            <label class="form-label" for="r-name">Nome</label>
            <input
              id="r-name"
              ref="ruleNameInput"
              v-model="form.name"
              type="text"
              placeholder="Ex: Permitir SSH admin"
            />
          </div>
        </div>
        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="r-family">Família de endereços</label>
            <UiSelect
              id="r-family"
              :model-value="form.family"
              :options="familyOptions"
              aria-label="Família de endereços da regra"
              @update:model-value="setFamily"
            />
          </div>
          <div class="form-group">
            <label class="form-label" for="r-proto">Protocolo</label>
            <UiSelect
              id="r-proto"
              :model-value="form.protocol"
              :options="protocolOptions"
              aria-label="Protocolo da regra"
              @update:model-value="setProtocol"
            />
          </div>
        </div>
        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="r-src">Origem (IP/CIDR)</label>
            <input
              id="r-src"
              v-model="form.srcAddr"
              type="text"
              class="fw-mono-input"
              placeholder="any, 192.0.2.0/24 ou 2001:db8::/32"
            />
          </div>
          <div class="form-group">
            <label class="form-label" for="r-dst">Destino (IP/CIDR)</label>
            <input
              id="r-dst"
              v-model="form.dstAddr"
              type="text"
              class="fw-mono-input"
              placeholder="any, 198.51.100.10 ou 2001:db8::10"
            />
          </div>
        </div>
        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="r-port">Porta(s)</label>
            <input
              id="r-port"
              v-model="form.dstPort"
              type="text"
              class="fw-mono-input"
              placeholder="22 ou 80,443 ou 1024-65535"
            />
          </div>
          <div class="form-group">
            <label class="form-label" for="r-action">Ação</label>
            <UiSelect
              id="r-action"
              :model-value="form.action"
              :options="actionOptions"
              aria-label="Ação da regra"
              @update:model-value="setAction"
            />
          </div>
        </div>
        <div class="form-row full">
          <div class="form-group">
            <label class="form-label" for="r-desc">Descrição</label>
            <input
              id="r-desc"
              v-model="form.description"
              type="text"
              placeholder="Opcional"
            />
          </div>
        </div>
        <div v-if="formError" class="fw-form-error" role="alert">
          {{ formError }}
        </div>
        <div class="modal-footer">
          <button
            type="button"
            class="btn btn-ghost"
            :disabled="saveBusy"
            @click="closeRuleModal"
          >
            Cancelar
          </button>
          <button type="submit" class="btn btn-primary" :disabled="saveBusy">
            {{ saveBusy ? 'Salvando…' : 'Salvar regra' }}
          </button>
        </div>
      </form>
    </div>

    <div
      :class="['toast', 'fw-toast', toastType, { show: toastVisible }]"
      role="status"
      aria-live="polite"
    >
      {{ toastMessage }}
    </div>

    <UiConfirmDialog
      id="firewall-confirm-dialog"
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

<style scoped src="./firewall.css"></style>
