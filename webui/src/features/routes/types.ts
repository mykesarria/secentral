export type RouteKind = 'default' | 'direto' | 'estática' | 'kernel'

export interface RouteEntry {
  id: string
  destination: string
  gateway: string
  networkInterface: string
  metric: number
  kind: RouteKind
  removable: boolean
}
