import {
  computed,
  nextTick,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
} from 'vue'

import {
  createNatRule,
  deleteNatRule,
  fetchNatRules,
  toggleNatRule,
} from './nat.api'
import { useConfirmDialog } from '@/shared/ui/useConfirmDialog'
import { protocolsInUse } from './nat.utils'
import type {
  NatRule,
  NatRuleForm,
  NatRulePayload,
  NatRuntimeStatus,
  ToastType,
} from './types'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

export function useNat() {
  const pageRoot = ref<HTMLElement | null>(null)
  const ruleNameInput = ref<HTMLInputElement | null>(null)
  const rules = ref<NatRule[]>([])
  const loading = ref(false)
  const hasLoaded = ref(false)
  const runtime = ref<NatRuntimeStatus>({
    mode: '',
    ipv4_only: true,
    enabled_rules: 0,
    applied_rules: 0,
    desired_signature: '',
    applied_signature: '',
    synchronized: false,
    last_applied_at: '',
  })
  const loadError = ref('')
  const ruleBusyIDs = ref(new Set<string>())

  const modalOpen = ref(false)
  const saveBusy = ref(false)
  const formError = ref('')
  const form = reactive<NatRuleForm>({
    name: '',
    protocol: 'tcp',
    interfaceName: '',
    externalPort: '',
    internalPort: '',
    internalIP: '',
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
  const protocolSummary = computed(() => protocolsInUse(rules.value))
  const activeLabel = computed(() =>
    hasLoaded.value ? activeCount.value : '—',
  )
  const disabledLabel = computed(() =>
    hasLoaded.value ? disabledCount.value : '—',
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

  async function loadRules() {
    const generation = ++loadGeneration
    loading.value = true
    loadError.value = ''
    try {
      const result = await fetchNatRules()
      if (generation === loadGeneration) {
        rules.value = result.rules
        runtime.value = result.runtime
        hasLoaded.value = true
      }
    } catch (error) {
      if (generation === loadGeneration) {
        loadError.value = errorMessage(error)
      }
    } finally {
      if (generation === loadGeneration) loading.value = false
    }
  }

  function resetForm() {
    form.name = ''
    form.protocol = 'tcp'
    form.interfaceName = ''
    form.externalPort = ''
    form.internalPort = ''
    form.internalIP = ''
    formError.value = ''
  }

  async function focusRuleName() {
    await nextTick()
    ruleNameInput.value?.focus()
  }

  function openModal() {
    if (runtime.value.mode === 'host') {
      showToast('Port Forward é exclusivo do modo Gateway.', 'warn')
      return
    }
    resetForm()
    modalOpen.value = true
    void focusRuleName()
  }

  function closeModal() {
    if (saveBusy.value) return
    modalOpen.value = false
    formError.value = ''
  }

  function payloadFromForm(): NatRulePayload {
    return {
      name: form.name.trim(),
      protocol: form.protocol,
      interface: form.interfaceName.trim(),
      ext_port: form.externalPort.trim(),
      int_ip: form.internalIP.trim(),
      int_port: form.internalPort.trim(),
      enabled: true,
    }
  }

  async function submitRule() {
    const payload = payloadFromForm()
    if (
      !payload.name ||
      !payload.interface ||
      !payload.ext_port ||
      !payload.int_ip ||
      !payload.int_port
    ) {
      formError.value = 'Preencha todos os campos.'
      if (!payload.name) await focusRuleName()
      return
    }

    saveBusy.value = true
    formError.value = ''
    try {
      await createNatRule(payload)
      modalOpen.value = false
      await loadRules()
      showToast('Port Forward criado!', 'ok')
    } catch (error) {
      formError.value = errorMessage(error)
    } finally {
      saveBusy.value = false
    }
  }

  async function toggleRule(rule: NatRule) {
    if (runtime.value.mode === 'host' && !rule.enabled) {
      showToast('Port Forward não pode ser habilitado no modo Host.', 'warn')
      return
    }
    if (isRuleBusy(rule.id)) return
    setRuleBusy(rule.id, true)
    try {
      await toggleNatRule(rule.id, !rule.enabled)
      await loadRules()
    } catch (error) {
      showToast(`Erro ao atualizar NAT: ${errorMessage(error)}`, 'warn')
    } finally {
      setRuleBusy(rule.id, false)
    }
  }

  async function removeRule(rule: NatRule) {
    if (isRuleBusy(rule.id)) return
    const accepted = await requestConfirmation({
      title: 'Remover Port Forward?',
      message: `A regra “${rule.name}” será removida permanentemente.`,
      confirmLabel: 'Remover regra',
      tone: 'danger',
    })
    if (!accepted) return

    setRuleBusy(rule.id, true)
    try {
      await deleteNatRule(rule.id)
      showToast('Port Forward removido', 'ok')
      await loadRules()
    } catch (error) {
      showToast(`Erro ao remover: ${errorMessage(error)}`, 'warn')
    } finally {
      setRuleBusy(rule.id, false)
    }
  }

  function syncPageActivity() {
    if (pageRoot.value?.classList.contains('active')) {
      void loadRules()
    } else if (modalOpen.value) {
      closeModal()
    }
  }

  onMounted(() => {
    if (pageRoot.value) {
      activeObserver = new MutationObserver(syncPageActivity)
      activeObserver.observe(pageRoot.value, {
        attributes: true,
        attributeFilter: ['class'],
      })
      syncPageActivity()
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
  }
}
