import { onBeforeUnmount, ref } from 'vue'

export type ToastTone = 'ok' | 'warn' | 'info'

export function useTransientToast(duration = 3000) {
  const toastVisible = ref(false)
  const toastMessage = ref('')
  const toastTone = ref<ToastTone>('ok')
  let toastTimer: number | undefined

  function showToast(message: string, tone: ToastTone = 'ok') {
    toastMessage.value = message
    toastTone.value = tone
    toastVisible.value = true
    if (toastTimer) window.clearTimeout(toastTimer)
    toastTimer = window.setTimeout(() => {
      toastVisible.value = false
    }, duration)
  }

  onBeforeUnmount(() => {
    if (toastTimer) window.clearTimeout(toastTimer)
  })

  return {
    toastVisible,
    toastMessage,
    toastTone,
    showToast,
  }
}
