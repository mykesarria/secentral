export const DASHBOARD_INTERFACES_EVENT =
  'secentral:dashboard-interfaces'
export const DASHBOARD_SYSTEM_EVENT = 'secentral:dashboard-system'

export interface DashboardInterfaceCard {
  name: string
  type: string
  ip: string
  mac: string
  speed: string
  mode: string
  status: 'up' | 'down'
  rx: string
  tx: string
}

export interface DashboardSystemSnapshot {
  hostname: string
  osName: string
  kernelVersion: string
}

export function publishDashboardInterfaces(
  interfaces: DashboardInterfaceCard[],
) {
  window.dispatchEvent(
    new CustomEvent<DashboardInterfaceCard[]>(
      DASHBOARD_INTERFACES_EVENT,
      { detail: interfaces },
    ),
  )
}

export function publishDashboardSystem(
  snapshot: DashboardSystemSnapshot,
) {
  window.dispatchEvent(
    new CustomEvent<DashboardSystemSnapshot>(
      DASHBOARD_SYSTEM_EVENT,
      { detail: snapshot },
    ),
  )
}
