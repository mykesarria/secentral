import { computed, ref } from 'vue'

import { dhcpLeases } from './dhcp.mock'

export function useDhcp() {
  const search = ref('')

  const visibleLeases = computed(() => {
    const query = search.value.trim().toLocaleLowerCase('pt-BR')
    if (!query) return dhcpLeases
    return dhcpLeases.filter((lease) =>
      [lease.hostname, lease.ip, lease.mac].some(
        (value) => value.toLocaleLowerCase('pt-BR').includes(query),
      ),
    )
  })

  return {
    search,
    visibleLeases,
  }
}
