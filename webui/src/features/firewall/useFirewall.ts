import {
  computed,
  nextTick,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
} from 'vue'

import {
  applyFirewallRules,
  cancelFirewallChange,
  confirmFirewallChange,
  createFirewallRule,
  deleteFirewallRule,
  fetchFirewallRules,
  fetchFirewallStatus,
  setFirewallRuleEnabled,
  updateFirewallRule,
} from './firewall.api'
import { useConfirmDialog } from '@/shared/ui/useConfirmDialog'
import {
  action,
  isProtectedSystemRule,
  normalizePortExpression,
  policyForChain,
  protocol,
  ruleMatchesSearch,
} from './firewall.utils'
import type {
  FirewallChain,
  FirewallRule,
  FirewallRuleForm,
  FirewallRulePayload,
  FirewallRuntimeStatus,
  FirewallWriteResult,
  ToastType,
} from './types'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

export function useFirewall() {
  const pageRoot = ref<HTMLElement | null>(null)
  const ruleNameInput = ref<HTMLInputElement | null>(null)
  const rules = ref<FirewallRule[]>([])
  const activeChain = ref<FirewallChain>('input')
  const searchQuery = ref('')
  const loading = ref(false)
  const loadError = ref('')
  const runtimeLoading = ref(false)
  const runtimeError = ref('')
  const runtimeStatus = ref<FirewallRuntimeStatus>({
    status: 'unknown',
    version: '',
    table: 'inet secentral',
    backend: 'Netlink',
    mode: '',
    configured_rules: 0,
    enabled_rules: 0,
    disabled_rules: 0,
    applied_policies: 0,
    desired_signature: '',
    applied_signature: '',
    synchronized: false,
    last_applied_at: '',
  })
  const applyBusy = ref(false)
  const ruleBusyIDs = ref(new Set<string>())

  const modalOpen = ref(false)
  const saveBusy = ref(false)
  const formError = ref('')
  const editingRule = ref<FirewallRule | null>(null)
  const form = reactive<FirewallRuleForm>({
    name: '',
    description: '',
    chain: 'input',
    family: 'any',
    protocol: 'tcp',
    srcAddr: '',
    dstAddr: '',
    dstPort: '',
    action: 'pass',
  })

  const toastVisible = ref(false)
  const toastMessage = ref('')
  const toastType = ref<ToastType>('ok')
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

  let activeObserver: MutationObserver | undefined
  let toastTimer: number | undefined
  let loadGeneration = 0

  const activeCount = computed(
    () => rules.value.filter((rule) => rule.enabled).length,
  )
  const disabledCount = computed(
    () => rules.value.filter((rule) => !rule.enabled).length,
  )
  const configuredCount = computed(() => rules.value.length)
  const runtimeState = computed(() => {
    if (runtimeLoading.value && runtimeStatus.value.status === 'unknown') return 'checking'
    if (runtimeError.value || runtimeStatus.value.warning) return 'unknown'
    return runtimeStatus.value.status
  })
  const runtimeStateLabel = computed(() => {
    if (runtimeState.value === 'checking') return 'Verificando'
    if (runtimeState.value === 'active') return 'Ativo'
    if (runtimeState.value === 'safe_mode') return 'Modo seguro'
    if (runtimeState.value === 'inactive') return 'Inativo'
    return 'Indisponível'
  })
  const runtimeModeLabel = computed(() => {
    if (runtimeStatus.value.mode === 'gateway') return 'Gateway'
    if (runtimeStatus.value.mode === 'host') return 'Host'
    return '—'
  })
  const runtimeVersionLabel = computed(() =>
    runtimeStatus.value.version.trim() || 'versão não informada',
  )
  const lastAppliedLabel = computed(() => {
    const raw = runtimeStatus.value.last_applied_at
    if (!raw) return 'ainda não confirmado'
    const date = new Date(raw)
    if (!Number.isFinite(date.getTime())) return 'data indisponível'
    return date.toLocaleString('pt-BR')
  })
  const expectedAppliedCount = computed(() =>
    rules.value.filter((rule) =>
      rule.enabled && !(runtimeStatus.value.mode === 'host' && rule.chain === 'forward'),
    ).length,
  )
  const runtimeSynchronized = computed(() =>
    runtimeStatus.value.status === 'active' && runtimeStatus.value.synchronized,
  )
  const visibleRules = computed(() =>
    rules.value.filter(
      (rule) =>
        rule.chain === activeChain.value &&
        ruleMatchesSearch(rule, searchQuery.value),
    ),
  )
  const policy = computed(() => policyForChain(activeChain.value))
  const modalTitle = computed(() =>
    editingRule.value ? 'Editar regra' : 'Nova regra de firewall',
  )

  function showToast(message: string, type: ToastType = 'ok') {
    toastMessage.value = message
    toastType.value = type
    toastVisible.value = true
    if (toastTimer) window.clearTimeout(toastTimer)
    toastTimer = window.setTimeout(() => {
      toastVisible.value = false
    }, 3000)
  }

  function setRuleBusy(id: string, busy: boolean) {
    const next = new Set(ruleBusyIDs.value)
    if (busy) next.add(id)
    else next.delete(id)
    ruleBusyIDs.value = next
  }

  function isRuleBusy(id: string): boolean {
    return ruleBusyIDs.value.has(id)
  }

  async function loadRuntimeStatus() {
    runtimeLoading.value = true
    runtimeError.value = ''
    try {
      runtimeStatus.value = await fetchFirewallStatus()
      if (runtimeStatus.value.mode === 'host' && activeChain.value === 'forward') {
        activeChain.value = 'input'
      }
      if (runtimeStatus.value.warning) {
        runtimeError.value = runtimeStatus.value.warning
      }
    } catch (error) {
      runtimeError.value = errorMessage(error)
      runtimeStatus.value = {
        ...runtimeStatus.value,
        status: 'unknown',
        warning: runtimeError.value,
      }
    } finally {
      runtimeLoading.value = false
    }
  }

  async function loadRules() {
    const generation = ++loadGeneration
    loading.value = true
    loadError.value = ''
    try {
      const loadedRules = await fetchFirewallRules()
      if (generation === loadGeneration) rules.value = loadedRules
    } catch (error) {
      if (generation === loadGeneration) {
        loadError.value = errorMessage(error)
      }
    } finally {
      if (generation === loadGeneration) loading.value = false
    }
    if (generation === loadGeneration) void loadRuntimeStatus()
  }

  function selectChain(chain: FirewallChain) {
    if (chain === 'forward' && runtimeStatus.value.mode === 'host') {
      showToast('Encaminhamento é exclusivo do modo Gateway.', 'warn')
      return
    }
    activeChain.value = chain
  }

  function resetForm() {
    form.name = ''
    form.description = ''
    form.chain = activeChain.value
    form.family = 'any'
    form.protocol = 'tcp'
    form.srcAddr = ''
    form.dstAddr = ''
    form.dstPort = ''
    form.action = 'pass'
    formError.value = ''
  }

  async function focusRuleName() {
    await nextTick()
    ruleNameInput.value?.focus()
  }

  function openRuleModal() {
    if (activeChain.value === 'forward' && runtimeStatus.value.mode === 'host') {
      showToast('Regras de encaminhamento são exclusivas do modo Gateway.', 'warn')
      return
    }
    editingRule.value = null
    resetForm()
    modalOpen.value = true
    void focusRuleName()
  }

  function editRule(rule: FirewallRule) {
    if (isProtectedSystemRule(rule)) {
      showToast('Esta regra estrutural é protegida pelo sistema.', 'warn')
      return
    }
    editingRule.value = rule
    form.name = rule.name
    form.description = rule.description
    form.chain = rule.chain
    form.family = rule.family
    form.protocol = protocol(rule.protocol)
    form.srcAddr = rule.src_addr === 'any' ? '' : rule.src_addr
    form.dstAddr = rule.dst_addr === 'any' ? '' : rule.dst_addr
    form.dstPort = rule.dst_port === 'any' ? '' : rule.dst_port
    form.action = action(rule.action)
    formError.value = ''
    modalOpen.value = true
    void focusRuleName()
  }

  function closeRuleModal() {
    if (saveBusy.value) return
    modalOpen.value = false
    formError.value = ''
  }

  function formPayload(): FirewallRulePayload {
    const existing = editingRule.value
    return {
      ...(existing ? { priority: existing.priority } : {}),
      name: form.name.trim(),
      description: form.description,
      chain: form.chain,
      family: form.family,
      protocol: form.protocol,
      src_addr: form.srcAddr.trim() || 'any',
      dst_addr: form.dstAddr.trim() || 'any',
      src_port: existing
        ? normalizePortExpression(existing.src_port)
        : '',
      dst_port: normalizePortExpression(form.dstPort.trim()) || 'any',
      action: form.action,
      enabled: existing?.enabled ?? true,
    }
  }

  async function saveRule() {
    if (!form.name.trim()) {
      formError.value = 'Nome obrigatório.'
      await focusRuleName()
      return
    }

    saveBusy.value = true
    formError.value = ''
    try {
      const result = editingRule.value
        ? await updateFirewallRule(editingRule.value.id, formPayload())
        : await createFirewallRule(formPayload())
      const confirmed = await confirmTemporaryChange(result, 'A regra')
      closeRuleModalAfterSave()
      await loadRules()
      if (confirmed && result.warning) {
        showToast(`Regra confirmada com aviso: ${result.warning}`, 'warn')
      }
    } catch (error) {
      formError.value = errorMessage(error)
    } finally {
      saveBusy.value = false
    }
  }

  async function confirmTemporaryChange(
    result: FirewallWriteResult,
    description: string,
  ): Promise<boolean> {
    const pending = result.pending
    if (!pending) return true
    const seconds = Math.max(1, pending.timeout_seconds || 60)
    const accepted = await requestConfirmation({
      title: 'Confirmar alteração do firewall?',
      message: `${description} foi aplicada temporariamente. Confirme em até ${seconds} segundos. Se você perder o acesso, fechar esta janela sem confirmar ou rejeitar a alteração, a política anterior será restaurada automaticamente.`,
      confirmLabel: 'Manter alteração',
      cancelLabel: 'Reverter agora',
      tone: 'warning',
    })
    if (!accepted) {
      await cancelFirewallChange(pending.id)
      showToast('Alteração revertida; a política anterior foi restaurada.', 'info')
      return false
    }
    await confirmFirewallChange(pending.id)
    showToast('Alteração confirmada e persistida.', 'ok')
    return true
  }

  function closeRuleModalAfterSave() {
    modalOpen.value = false
    formError.value = ''
  }

  async function toggleRule(rule: FirewallRule) {
    if (isProtectedSystemRule(rule)) {
      showToast('Esta regra estrutural é protegida pelo sistema.', 'warn')
      return
    }
    if (isRuleBusy(rule.id)) return

    setRuleBusy(rule.id, true)
    try {
      const result = await setFirewallRuleEnabled(rule.id, !rule.enabled)
      await confirmTemporaryChange(result, 'A alteração de estado da regra')
      await loadRules()
    } catch (error) {
      showToast(`Erro ao alternar regra: ${errorMessage(error)}`, 'warn')
    } finally {
      setRuleBusy(rule.id, false)
    }
  }

  async function removeRule(rule: FirewallRule) {
    if (isProtectedSystemRule(rule)) {
      showToast('Esta regra estrutural é protegida pelo sistema.', 'warn')
      return
    }
    if (isRuleBusy(rule.id)) return
    const accepted = await requestConfirmation({
      title: 'Remover regra de firewall?',
      message: `A regra “${rule.name}” será removida permanentemente.`,
      confirmLabel: 'Remover regra',
      tone: 'danger',
    })
    if (!accepted) return

    setRuleBusy(rule.id, true)
    try {
      const result = await deleteFirewallRule(rule.id)
      await confirmTemporaryChange(result, 'A remoção da regra')
      await loadRules()
    } catch (error) {
      showToast(`Erro ao remover: ${errorMessage(error)}`, 'warn')
    } finally {
      setRuleBusy(rule.id, false)
    }
  }

  async function applyRules() {
    if (applyBusy.value) return
    applyBusy.value = true
    try {
      await applyFirewallRules()
      await loadRuntimeStatus()
      showToast(
        'Regras aplicadas via Netlink — nftables atualizado',
        'ok',
      )
    } catch (error) {
      showToast(`Erro ao aplicar: ${errorMessage(error)}`, 'warn')
    } finally {
      applyBusy.value = false
    }
  }

  function syncPageActivity() {
    if (pageRoot.value?.classList.contains('active')) {
      void loadRules()
    } else if (modalOpen.value) {
      closeRuleModal()
    }
  }

  onMounted(() => {
    void loadRules()
    if (pageRoot.value) {
      activeObserver = new MutationObserver(syncPageActivity)
      activeObserver.observe(pageRoot.value, {
        attributes: true,
        attributeFilter: ['class'],
      })
    }
  })

  onBeforeUnmount(() => {
    activeObserver?.disconnect()
    if (toastTimer) window.clearTimeout(toastTimer)
  })

  return {
    pageRoot,
    ruleNameInput,
    rules,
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
    expectedAppliedCount,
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
    loadRuntimeStatus,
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
  }
}
