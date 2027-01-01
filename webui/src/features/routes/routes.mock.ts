import type { RouteEntry, RouteKind } from './types'

export const routeEntries: RouteEntry[] = [
  {
    id: 'default',
    destination: '0.0.0.0/0',
    gateway: '203.0.113.1',
    networkInterface: 'eth0',
    metric: 100,
    kind: 'default',
    removable: false,
  },
  {
    id: 'lan',
    destination: '192.168.1.0/24',
    gateway: 'link',
    networkInterface: 'eth1',
    metric: 0,
    kind: 'direto',
    removable: false,
  },
  {
    id: 'static-office',
    destination: '10.10.0.0/16',
    gateway: '192.168.1.254',
    networkInterface: 'eth1',
    metric: 50,
    kind: 'estática',
    removable: true,
  },
  {
    id: 'loopback',
    destination: '127.0.0.0/8',
    gateway: 'link',
    networkInterface: 'lo',
    metric: 0,
    kind: 'kernel',
    removable: false,
  },
]

export const routeKindClass: Record<RouteKind, string> = {
  default: 'pill-info',
  direto: 'pill-ok',
  estática: 'pill-gray',
  kernel: 'pill-gray',
}
