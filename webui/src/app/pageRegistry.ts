import { defineAsyncComponent, markRaw, type Component } from 'vue'

import AppPageError from './AppPageError.vue'
import AppPageLoading from './AppPageLoading.vue'

export const pageIds = [
  'dashboard',
  'firewall',
  'nat',
  'connections',
  'dns',
  'idsips',
  'tetragon',
  'vpn',
  'network',
  'system',
  'logs',
] as const

export type PageId = (typeof pageIds)[number]

export interface PageDefinition {
  id: PageId
  title: string
  label: string
  section: string
  description: string
  icon: string
  component: Component
}

type PageLoader = () => Promise<{ default: Component }>

function lazyPage(loader: PageLoader): Component {
  return markRaw(defineAsyncComponent({
    loader,
    delay: 120,
    timeout: 30_000,
    loadingComponent: AppPageLoading,
    errorComponent: AppPageError,
    onError(_error, retry, fail, attempts) {
      if (attempts <= 2) {
        window.setTimeout(retry, attempts * 350)
        return
      }
      fail()
    },
  }))
}

export const pages: Record<PageId, PageDefinition> = {
  dashboard: {
    id: 'dashboard',
    title: 'Dashboard',
    label: 'Dashboard',
    section: 'Visão geral',
    description: 'Estado operacional e telemetria do endpoint.',
    icon: 'home',
    component: lazyPage(() => import('@/features/dashboard/DashboardView.vue')),
  },
  firewall: {
    id: 'firewall',
    title: 'Firewall — Regras',
    label: 'Firewall',
    section: 'Proteção de rede',
    description: 'Políticas e regras de filtragem do tráfego.',
    icon: 'shield',
    component: lazyPage(() => import('@/features/firewall/FirewallView.vue')),
  },
  nat: {
    id: 'nat',
    title: 'NAT — Port Forward',
    label: 'NAT',
    section: 'Proteção de rede',
    description: 'Tradução de endereços e publicação controlada de serviços.',
    icon: 'arrow-left-right',
    component: lazyPage(() => import('@/features/nat/NatView.vue')),
  },
  connections: {
    id: 'connections',
    title: 'Conexões de rede',
    label: 'Conexões',
    section: 'Observabilidade',
    description: 'Fluxos do host, da LAN e do gateway em tempo real.',
    icon: 'globe',
    component: lazyPage(() => import('@/features/connections/ConnectionsView.vue')),
  },
  dns: {
    id: 'dns',
    title: 'DNS — Unbound',
    label: 'DNS',
    section: 'Serviços de rede',
    description: 'Resolução, proteção DNS e políticas do Unbound.',
    icon: 'database',
    component: lazyPage(() => import('@/features/dns/DnsView.vue')),
  },
  idsips: {
    id: 'idsips',
    title: 'IDS / IPS — Suricata',
    label: 'IDS / IPS',
    section: 'Proteção de rede',
    description: 'Detecção e prevenção de intrusões com Suricata.',
    icon: 'zap',
    component: lazyPage(() => import('@/features/ids-ips/IdsIpsView.vue')),
  },
  vpn: {
    id: 'vpn',
    title: 'VPN — WireGuard',
    label: 'VPN',
    section: 'Conectividade segura',
    description: 'Acesso remoto e túneis WireGuard.',
    icon: 'lock-keyhole',
    component: lazyPage(() => import('@/features/vpn/VPNView.vue')),
  },
  network: {
    id: 'network',
    title: 'Rede — Interfaces, Rotas e DHCP',
    label: 'Rede',
    section: 'Infraestrutura',
    description: 'Interfaces, redes lógicas, rotas e DHCP.',
    icon: 'network',
    component: lazyPage(() => import('@/features/network/NetworkView.vue')),
  },
  system: {
    id: 'system',
    title: 'Config geral',
    label: 'Config',
    section: 'Administração',
    description: 'Preferências, serviços, usuários e manutenção.',
    icon: 'settings',
    component: lazyPage(() => import('@/features/settings/SettingsView.vue')),
  },
  tetragon: {
    id: 'tetragon',
    title: 'Segurança — Central de Segurança',
    label: 'Segurança',
    section: 'Segurança',
    description: 'Postura do endpoint e correlação de sinais.',
    icon: 'shield-check',
    component: lazyPage(() => import('@/features/security/SecurityView.vue')),
  },
  logs: {
    id: 'logs',
    title: 'Auditoria e observabilidade',
    label: 'Auditoria',
    section: 'Administração',
    description: 'Eventos, trilhas de auditoria e diagnóstico.',
    icon: 'file-text',
    component: lazyPage(() => import('@/features/logs/LogsView.vue')),
  },
}

export function isPageId(value: string): value is PageId {
  return pageIds.includes(value as PageId)
}
