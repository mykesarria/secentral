import {
  computed,
  nextTick,
  onMounted,
  reactive,
  ref,
} from 'vue'

import { useConfirmDialog } from '@/shared/ui/useConfirmDialog'
import { useTransientToast } from '@/shared/ui/useTransientToast'
import {
  createBlocklist,
  fetchBlocklists,
  removeBlocklist,
  setBlocklistEnabled,
  updateAllBlocklists,
  updateBlocklist,
} from './blocklists.api'
import {
  blocklistMatchesSearch,
  timeAgo,
} from './blocklists.utils'
import type {
  BlocklistApplySummary,
  CreateBlocklistPayload,
} from './types'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

function applySummaryMessage(
  prefix: string,
  summary: BlocklistApplySummary,
): string {
  const applied = `${prefix}: ${summary.ipv4CIDRs.toLocaleString('pt-BR')} IPv4 · ${summary.ipv6CIDRs.toLocaleString('pt-BR')} IPv6`
  return summary.skippedProtected > 0
    ? `${applied} · ${summary.skippedProtected.toLocaleString('pt-BR')} redes locais/reservadas ignoradas`
    : applied
}

export function useBlocklists() {
  const blocklists = ref<Awaited<ReturnType<typeof fetchBlocklists>>>([])
  const search = ref('')
  const loading = ref(false)
  const loadError = ref('')
  const busyIDs = ref(new Set<string>())
  const updatingAll = ref(false)
  const editorOpen = ref(false)
  const editorSaving = ref(false)
  const editorError = ref('')
  const editorURLInput = ref<HTMLInputElement | null>(null)
  const newBlocklist = reactive<CreateBlocklistPayload>({
    name: '',
    url: '',
    category: 'ip',
    format: 'cidr',
  })
  const {
    toastVisible,
    toastMessage,
    toastTone,
    showToast,
  } = useTransientToast()
  const {
    confirmOpen,
    confirmTitle,
    confirmMessage,
    confirmLabel,
    cancelLabel,
    confirmTone,
    requestConfirmation,
    acceptConfirmation,
    cancelConfirmation,
  } = useConfirmDialog()

  let loadGeneration = 0

  const visibleBlocklists = computed(
    () => blocklists.value.filter(
      (item) => blocklistMatchesSearch(item, search.value),
    ),
  )
  const activeIPCount = computed(
    () => blocklists.value
      .filter((item) => item.enabled)
      .reduce((total, item) => total + item.entryCount, 0),
  )
  const enabledCount = computed(
    () => blocklists.value.filter((item) => item.enabled).length,
  )
  const catalogCount = computed(() => blocklists.value.length)
  const lastUpdated = computed(() => {
    const newest = blocklists.value.reduce((latest, item) => {
      const timestamp = new Date(item.lastFetched).getTime()
      return Number.isFinite(timestamp) && timestamp > latest
        ? timestamp
        : latest
    }, 0)
    return newest ? timeAgo(new Date(newest).toISOString()) : 'nunca'
  })
  const anyListBusy = computed(
    () => busyIDs.value.size > 0 || updatingAll.value,
  )

  function setBusy(id: string, busy: boolean) {
    const next = new Set(busyIDs.value)
    if (busy) next.add(id)
    else next.delete(id)
    busyIDs.value = next
  }

  async function loadBlocklists() {
    const generation = ++loadGeneration
    loading.value = true
    loadError.value = ''
    try {
      const loaded = await fetchBlocklists()
      if (generation === loadGeneration) blocklists.value = loaded
    } catch (error) {
      if (generation === loadGeneration) {
        loadError.value = errorMessage(error)
      }
    } finally {
      if (generation === loadGeneration) loading.value = false
    }
  }

  async function toggleBlocklist(id: string, enabled: boolean) {
    if (anyListBusy.value) return
    setBusy(id, true)
    try {
      await setBlocklistEnabled(id, enabled)
      showToast(
        enabled
          ? 'Lista habilitada. Atualize e aplique para efetivar.'
          : 'Lista desabilitada. Atualize e aplique para remover seus endereços.',
        'info',
      )
      await loadBlocklists()
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      setBusy(id, false)
    }
  }

  async function updateOne(id: string) {
    if (anyListBusy.value) return
    setBusy(id, true)
    showToast('Atualizando e aplicando a blocklist de IP…', 'info')
    try {
      const summary = await updateBlocklist(id)
      await loadBlocklists()
      showToast(
        applySummaryMessage('Blocklist de IP aplicada', summary),
        summary.warnings.length > 0 ? 'warn' : 'ok',
      )
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      setBusy(id, false)
    }
  }

  async function updateAll() {
    if (updatingAll.value || busyIDs.value.size > 0) return
    updatingAll.value = true
    showToast('Atualizando e aplicando as blocklists de IP…', 'info')
    try {
      const summary = await updateAllBlocklists()
      await loadBlocklists()
      showToast(
        applySummaryMessage('Blocklists de IP aplicadas', summary),
        summary.warnings.length > 0 ? 'warn' : 'ok',
      )
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      updatingAll.value = false
    }
  }

  async function removeOne(id: string) {
    if (anyListBusy.value) return
    const blocklist = blocklists.value.find((item) => item.id === id)
    const accepted = await requestConfirmation({
      title: 'Remover blocklist?',
      message: blocklist
        ? `A lista “${blocklist.name}” será removida permanentemente.`
        : 'Esta lista será removida permanentemente.',
      confirmLabel: 'Remover lista',
      tone: 'danger',
    })
    if (!accepted) return
    if (anyListBusy.value) return

    setBusy(id, true)
    try {
      await removeBlocklist(id)
      showToast(
        'Lista removida. Aplique a seleção para retirar seus endereços.',
        'info',
      )
      await loadBlocklists()
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      setBusy(id, false)
    }
  }

  async function focusEditorURL() {
    await nextTick()
    editorURLInput.value?.focus()
  }

  function openBlocklistEditor() {
    if (anyListBusy.value) return
    newBlocklist.name = ''
    newBlocklist.url = ''
    newBlocklist.category = 'ip'
    newBlocklist.format = 'cidr'
    editorError.value = ''
    editorOpen.value = true
    void focusEditorURL()
  }

  function closeBlocklistEditor() {
    if (editorSaving.value) return
    editorOpen.value = false
    editorError.value = ''
  }

  async function saveBlocklist() {
    const url = newBlocklist.url.trim()
    const name = newBlocklist.name.trim()
    if (!url) {
      editorError.value = 'Informe a URL da blocklist.'
      await focusEditorURL()
      return
    }
    if (!name) {
      editorError.value = 'Informe um nome para identificar a lista.'
      return
    }
    try {
      const parsed = new URL(url)
      if (parsed.protocol !== 'https:' || !parsed.hostname) {
        throw new Error('invalid URL')
      }
    } catch {
      editorError.value = 'Use uma URL HTTPS válida.'
      await focusEditorURL()
      return
    }

    const payload: CreateBlocklistPayload = {
      name,
      url,
      category: 'ip',
      format: 'cidr',
    }

    editorSaving.value = true
    editorError.value = ''
    try {
      await createBlocklist(payload)
      editorOpen.value = false
      showToast(
        'Blocklist adicionada. Aplique a seleção para efetivar.',
        'info',
      )
      await loadBlocklists()
    } catch (error) {
      editorError.value = errorMessage(error)
    } finally {
      editorSaving.value = false
    }
  }

  onMounted(() => {
    void loadBlocklists()
  })

  return {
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
  }
}
