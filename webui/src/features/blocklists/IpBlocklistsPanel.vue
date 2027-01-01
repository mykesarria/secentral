<script setup lang="ts">
import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import { useBlocklists } from './useBlocklists'
import './blocklists.css'

const {
  search,
  loading,
  loadError,
  updatingAll,
  editorOpen,
  editorSaving,
  editorError,
  editorURLInput,
  newBlocklist,
  visibleBlocklists,
  activeIPCount,
  enabledCount,
  catalogCount,
  lastUpdated,
  anyListBusy,
  timeAgo,
  loadBlocklists,
  toggleBlocklist,
  updateOne,
  updateAll,
  removeOne,
  openBlocklistEditor,
  closeBlocklistEditor,
  saveBlocklist,
  toastVisible,
  toastMessage,
  toastTone,
  confirmOpen,
  confirmTitle,
  confirmMessage,
  confirmLabel,
  cancelLabel,
  confirmTone,
  acceptConfirmation,
  cancelConfirmation,
} = useBlocklists()

function isCustomBlocklist(id: string): boolean {
  return id.startsWith('custom-')
}
</script>

<template>
  <section class="blocklists-panel" aria-labelledby="ip-blocklists-title">
    <div class="blocklists-intro">
      <div>
        <h2 id="ip-blocklists-title">Listas de bloqueio IP</h2>
        <p>
          Fontes de endereços e redes suspeitas aplicadas aos conjuntos
          nftables. As blocklists DNS permanecem exclusivamente na tela DNS.
          A aplicação separa automaticamente os prefixos nos conjuntos
          IPv4 e IPv6, sem misturar larguras de endereço.
        </p>
      </div>
      <span class="pill pill-info">IP / CIDR</span>
    </div>

    <div class="stats-strip blocklists-stats">
      <div class="stat-cell">
        <div class="stat-label">Entradas em listas habilitadas</div>
        <div class="stat-val">
          {{ activeIPCount.toLocaleString('pt-BR') }}
        </div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Listas ativas</div>
        <div class="stat-val">{{ enabledCount }}</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Listas cadastradas</div>
        <div class="stat-val">{{ catalogCount }}</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">Última atualização</div>
        <div class="stat-val blocklists-compact-stat">
          {{ lastUpdated }}
        </div>
      </div>
    </div>

    <div class="toolbar blocklists-toolbar">
      <button
        type="button"
        class="btn btn-primary"
        :disabled="anyListBusy"
        @click="openBlocklistEditor"
      >
        + Adicionar lista
      </button>
      <button
        type="button"
        class="btn btn-ghost"
        :disabled="anyListBusy"
        @click="updateAll"
      >
        {{
          updatingAll
            ? 'Atualizando e aplicando…'
            : 'Atualizar e aplicar seleção'
        }}
      </button>
      <input
        v-model="search"
        type="search"
        class="toolbar-search"
        placeholder="Filtrar listas IP…"
        aria-label="Filtrar blocklists de IP"
      />
    </div>

    <div v-if="loadError" class="blocklists-error" role="alert">
      <span>{{ loadError }}</span>
      <button type="button" class="btn btn-ghost" @click="loadBlocklists">
        Tentar novamente
      </button>
    </div>

    <div id="bl-list" aria-live="polite">
      <div v-if="loading && !visibleBlocklists.length" class="bl-card">
        <div class="bl-name">Carregando blocklists…</div>
      </div>
      <div
        v-for="blocklist in visibleBlocklists"
        :key="blocklist.id"
        class="bl-card"
      >
        <div class="blocklists-copy">
          <div class="blocklists-name-row">
            <div class="bl-name">{{ blocklist.name }}</div>
            <span class="badge blocklists-source-badge">
              {{
                isCustomBlocklist(blocklist.id)
                  ? 'PERSONALIZADA'
                  : 'PRÉ-CONFIGURADA'
              }}
            </span>
            <span
              :class="[
                'badge',
                blocklist.enabled
                  ? 'blocklists-status-active'
                  : 'blocklists-status-disabled',
              ]"
            >
              {{ blocklist.enabled ? 'ATIVA' : 'DESATIVADA' }}
            </span>
          </div>
          <div
            v-if="blocklist.description"
            class="blocklists-description"
          >
            {{ blocklist.description }}
          </div>
          <div class="bl-sub">
            {{ blocklist.url }} ·
            <span class="num">
              {{ blocklist.entryCount.toLocaleString('pt-BR') }}
            </span>
            entradas<template v-if="blocklist.lastFetched">
              · {{ timeAgo(blocklist.lastFetched) }}
            </template>
          </div>
        </div>
        <div class="bl-right">
          <UiSwitch
            :checked="blocklist.enabled"
            :disabled="anyListBusy"
            :aria-label="
              `${blocklist.enabled ? 'Desativar' : 'Ativar'} ${blocklist.name}`
            "
            @toggle="toggleBlocklist(blocklist.id, $event)"
          />
          <button
            type="button"
            class="btn btn-ghost blocklists-action"
            :disabled="
              anyListBusy || !blocklist.enabled
            "
            @click="updateOne(blocklist.id)"
          >
            Atualizar e aplicar
          </button>
          <button
            v-if="isCustomBlocklist(blocklist.id)"
            type="button"
            class="btn btn-danger blocklists-remove"
            :disabled="anyListBusy"
            :aria-label="`Remover ${blocklist.name}`"
            @click="removeOne(blocklist.id)"
          >
            ×
          </button>
        </div>
      </div>
      <div
        v-if="!loading && !loadError && !visibleBlocklists.length"
        class="bl-card"
      >
        <div class="bl-name">Nenhuma blocklist de IP encontrada.</div>
      </div>
    </div>

    <div
      v-if="editorOpen"
      class="blocklists-modal-bg"
      role="dialog"
      aria-modal="true"
      aria-labelledby="blocklists-editor-title"
      @click.self="closeBlocklistEditor"
      @keydown.esc="closeBlocklistEditor"
    >
      <form class="blocklists-modal" @submit.prevent="saveBlocklist">
        <div id="blocklists-editor-title" class="blocklists-modal-title">
          Adicionar blocklist de IP
        </div>
        <p class="blocklists-modal-description">
          Cadastre uma fonte HTTPS em formato de um endereço IP ou CIDR por
          linha. A nova lista será criada ativa e deverá ser aplicada após o
          cadastro.
        </p>

        <div class="blocklists-form-group">
          <label for="blocklist-url">URL da blocklist</label>
          <input
            id="blocklist-url"
            ref="editorURLInput"
            v-model="newBlocklist.url"
            type="url"
            placeholder="https://exemplo.org/lista.txt"
            :disabled="editorSaving"
          />
        </div>

        <div class="blocklists-form-group">
          <label for="blocklist-name">Nome da lista</label>
          <input
            id="blocklist-name"
            v-model="newBlocklist.name"
            type="text"
            placeholder="Ex.: Lista SOC interna"
            :disabled="editorSaving"
          />
        </div>

        <div class="blocklists-format-note">
          <span>Categoria</span>
          <strong>IP / CIDR</strong>
          <span>Formato</span>
          <strong>um IP ou rede por linha</strong>
        </div>

        <div
          v-if="editorError"
          class="blocklists-form-error"
          role="alert"
        >
          {{ editorError }}
        </div>

        <div class="blocklists-modal-footer">
          <button
            type="button"
            class="btn btn-ghost"
            :disabled="editorSaving"
            @click="closeBlocklistEditor"
          >
            Cancelar
          </button>
          <button type="submit" class="btn btn-primary" :disabled="editorSaving">
            {{ editorSaving ? 'Adicionando…' : 'Adicionar lista IP' }}
          </button>
        </div>
      </form>
    </div>

    <div
      :class="['toast', toastTone, { show: toastVisible }]"
      role="status"
      aria-live="polite"
    >
      {{ toastMessage }}
    </div>

    <UiConfirmDialog
      id="blocklists-confirm-dialog"
      :open="confirmOpen"
      :title="confirmTitle"
      :message="confirmMessage"
      :confirm-label="confirmLabel"
      :cancel-label="cancelLabel"
      :tone="confirmTone"
      @confirm="acceptConfirmation"
      @cancel="cancelConfirmation"
    />
  </section>
</template>
