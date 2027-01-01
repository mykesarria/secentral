import { onBeforeUnmount, ref } from 'vue'

export type ConfirmDialogTone = 'default' | 'warning' | 'danger'

export interface ConfirmDialogOptions {
  title: string
  message: string
  confirmLabel?: string
  cancelLabel?: string
  tone?: ConfirmDialogTone
}

export function useConfirmDialog() {
  const confirmOpen = ref(false)
  const confirmTitle = ref('')
  const confirmMessage = ref('')
  const confirmLabel = ref('Confirmar')
  const cancelLabel = ref('Cancelar')
  const confirmTone = ref<ConfirmDialogTone>('default')

  let resolvePending: ((accepted: boolean) => void) | undefined

  function finish(accepted: boolean) {
    if (!confirmOpen.value && !resolvePending) return
    confirmOpen.value = false
    const resolve = resolvePending
    resolvePending = undefined
    resolve?.(accepted)
  }

  function requestConfirmation(
    options: ConfirmDialogOptions,
  ): Promise<boolean> {
    if (resolvePending) finish(false)

    confirmTitle.value = options.title
    confirmMessage.value = options.message
    confirmLabel.value = options.confirmLabel ?? 'Confirmar'
    cancelLabel.value = options.cancelLabel ?? 'Cancelar'
    confirmTone.value = options.tone ?? 'default'
    confirmOpen.value = true

    return new Promise<boolean>((resolve) => {
      resolvePending = resolve
    })
  }

  function acceptConfirmation() {
    finish(true)
  }

  function cancelConfirmation() {
    finish(false)
  }

  onBeforeUnmount(cancelConfirmation)

  return {
    confirmOpen,
    confirmTitle,
    confirmMessage,
    confirmLabel,
    cancelLabel,
    confirmTone,
    requestConfirmation,
    acceptConfirmation,
    cancelConfirmation,
  }
}
