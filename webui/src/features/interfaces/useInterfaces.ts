import { onBeforeUnmount, onMounted, ref } from 'vue'

import {
  DASHBOARD_INTERFACES_EVENT,
} from '@/shared/contracts/dashboard'
import type { DashboardInterfaceCard } from '@/shared/contracts/dashboard'

export function useInterfaces() {
  const interfaces = ref<DashboardInterfaceCard[]>([])

  function receiveInterfaces(event: Event) {
    const detail = (event as CustomEvent<unknown>).detail
    interfaces.value = Array.isArray(detail)
      ? detail as DashboardInterfaceCard[]
      : []
  }

  onMounted(() => {
    window.addEventListener(
      DASHBOARD_INTERFACES_EVENT,
      receiveInterfaces,
    )
  })

  onBeforeUnmount(() => {
    window.removeEventListener(
      DASHBOARD_INTERFACES_EVENT,
      receiveInterfaces,
    )
  })

  return {
    interfaces,
  }
}
