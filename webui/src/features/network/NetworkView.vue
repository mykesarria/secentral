<script setup lang="ts">
import { computed } from 'vue'
import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { useNetwork } from './useNetwork'
import type { RouteRow } from './useNetwork'
import type { NetworkDevice, NetworkInterface, NetworkTab } from './types'
import './network.css'

const roleOptions = [
  { value: 'unassigned', label: 'Sem função', description: 'Interface descoberta, sem política lógica atribuída.' },
  { value: 'host', label: 'Host', description: 'Interface principal da máquina protegida.' },
  { value: 'wan', label: 'WAN', description: 'Conexão externa ou provedor de Internet.' },
  { value: 'internal', label: 'Rede interna', description: 'Segmento interno genérico; pode ser reutilizado em várias interfaces e VLANs.' },
  { value: 'lan', label: 'LAN', description: 'Rede interna confiável; o mesmo papel pode ser usado em vários segmentos.' },
  { value: 'dmz', label: 'DMZ', description: 'Serviços publicados e isolados da LAN.' },
  { value: 'guest', label: 'Visitantes', description: 'Rede com acesso restrito à Internet.' },
  { value: 'iot', label: 'IoT/Câmeras', description: 'Dispositivos que exigem segmentação adicional.' },
] satisfies readonly UiSelectOption[]

const managementAccessOptions = [
  { value: 'wan-lan', label: 'WAN + LAN', description: 'Permite administrar também pela interface externa/upstream.' },
  { value: 'lan', label: 'Somente LAN', description: 'Restringe o painel à interface interna/de gerenciamento.' },
] satisfies readonly UiSelectOption[]

const addressModeOptions = [
  { value: 'system', label: 'Sistema / DHCP existente', description: 'Mantém Netplan, NetworkManager ou systemd-networkd como dono dos endereços.' },
  { value: 'none', label: 'Somente L2 / transporte VLAN', description: 'Mantém o link ativo, mas remove IPv4/IPv6 globais da interface pai.' },
  { value: 'static', label: 'Estático — SECENTRAL', description: 'O Net-Daemon aplica e restaura os prefixos configurados no boot.' },
] satisfies readonly UiSelectOption[]

const linkTypeOptions = [
  { value: 'bridge', label: 'Bridge', description: 'Une interfaces em uma rede de camada 2.' },
  { value: 'vlan', label: 'VLAN 802.1Q', description: 'Cria uma rede segmentada sobre uma interface pai.' },
  { value: 'dummy', label: 'Loopback virtual', description: 'Interface dummy persistente para endereços e serviços locais.' },
] satisfies readonly UiSelectOption[]

const familyOptions = [
  { value: 'all', label: 'IPv4 e IPv6' }, { value: 'ipv4', label: 'IPv4' },
  { value: 'ipv6', label: 'IPv6' },
] satisfies readonly UiSelectOption[]
const routeOriginOptions = [
  { value: 'main', label: 'Tabela principal' }, { value: 'managed', label: 'Gerenciadas pelo SECENTRAL' },
  { value: 'all', label: 'Todas as tabelas' },
] satisfies readonly UiSelectOption[]
const deviceStatusOptions = [
  { value: 'online', label: 'Online agora' }, { value: 'all', label: 'Online e histórico' },
  { value: 'offline', label: 'Histórico/offline' },
] satisfies readonly UiSelectOption[]
const deviceSourceOptions = [
  { value: 'all', label: 'Todas as detecções' }, { value: 'dhcp', label: 'Lease DHCP' },
  { value: 'reservation', label: 'Reserva' }, { value: 'neighbor', label: 'Vizinhança ARP/NDP' },
] satisfies readonly UiSelectOption[]
const deviceTypeOptions = [
  { value: 'generic', label: 'Genérico' }, { value: 'network', label: 'Equipamento de rede' },
  { value: 'windows', label: 'Windows' }, { value: 'linux', label: 'Linux' },
  { value: 'android', label: 'Android' }, { value: 'apple', label: 'Apple' },
  { value: 'camera', label: 'Câmera/DVR' }, { value: 'printer', label: 'Impressora' },
  { value: 'virtual', label: 'Máquina virtual' },
] satisfies readonly UiSelectOption[]
const ipv6ModeOptions = [
  { value: 'off', label: 'Desativado', description: 'Somente DHCPv4 nesta rede.' },
  { value: 'slaac', label: 'SLAAC / RA', description: 'Clientes criam o IPv6; dnsmasq anuncia o roteador.' },
  { value: 'stateless', label: 'SLAAC + DHCPv6', description: 'Endereço via SLAAC e opções via DHCPv6.' },
  { value: 'stateful', label: 'DHCPv6 stateful', description: 'Endereço IPv6 entregue por um pool controlado.' },
] satisfies readonly UiSelectOption[]
const pageLimitOptions = [10, 20, 50].map((value) => ({ value, label: `${value} por página` }))

const network = useNetwork()
const {
  pageRoot, primaryModalInput, overview, activeTab, loading, loaded, loadError, busy,
  formError, modal, interfaceSearch, managementAccess, routeSearch, routeFamily, routeOrigin,
  deviceSearch, deviceStatus, deviceSource, deviceLimit, devicePage, selectedDevice,
  interfaceForm, managedInterfaceForm, gatewayForm, routeForm, dhcpForm, reservationForm, deviceForm,
  physicalInterfaces, bridgeMemberInterfaces, selectableInterfaces, visibleInterfaces, visibleRoutes,
  defaultGateways, routeWarnings, gatewayWarnings, dhcpNetworks, dhcpEnabledNetworks, dhcpTopology,
  filteredDevices, paginatedDevices, devicePages,
  toastVisible, toastMessage, toastTone, confirmOpen, confirmTitle, confirmMessage,
  confirmLabel, cancelLabel, confirmTone, acceptConfirmation, cancelConfirmation,
  loadOverview, openInterface, openManagedInterface, openGateway, openRoute, openDHCP, openReservation,
  openDevice, closeModal, submitInterface, submitManagedInterface, submitGateway, submitRoute, submitDHCP,
  submitReservation, submitDevice, toggleDHCPService, toggleDHCPScope, removeDHCPScope,
  removeManagedInterface, removeGateway, removeRoute, removeReservation, removeDevice,
  setManagementAccess,
} = network

const contextualRoleOptions = computed(() => {
  if (overview.value.mode === 'gateway') return roleOptions
  const priority = ['host', 'internal', 'lan', 'unassigned', 'wan', 'dmz', 'guest', 'iot']
  return [...roleOptions].sort((left, right) =>
    priority.indexOf(String(left.value)) - priority.indexOf(String(right.value)))
})

const interfaceOptions = computed(() => selectableInterfaces.value.map((item) => ({
  value: item.name, label: item.name,
  description: overview.value.interface_profiles[item.name]?.display_name || item.ipv4[0] || item.ipv6[0] || item.status,
})))
const gatewayInterfaceOptions = computed(() => [...selectableInterfaces.value]
  .sort((left, right) => {
    const priority = (name: string) => {
      const role = overview.value.interface_profiles[name]?.role || 'unassigned'
      return overview.value.mode === 'gateway'
        ? ({ wan: 0, host: 1, unassigned: 2, internal: 3, lan: 3, dmz: 4, guest: 5, iot: 6 } as Record<string, number>)[role] ?? 8
        : ({ host: 0, wan: 1, unassigned: 2, internal: 3, lan: 3, dmz: 4, guest: 5, iot: 6 } as Record<string, number>)[role] ?? 8
    }
    return priority(left.name) - priority(right.name) || left.index - right.index
  })
  .map((item) => {
    const role = overview.value.interface_profiles[item.name]?.role || 'unassigned'
    return {
      value: item.name,
      label: item.name,
      description: `${roleLabel(role)} · ${item.ipv4[0] || item.ipv6[0] || statusLabel(item.status)}`,
    }
  }))
const managedLinkNames = computed(() => new Set(overview.value.configured_links.map((item) => item.name)))
const dhcpInterfaceOptions = computed(() => selectableInterfaces.value
  .filter((item) => {
    const role = overview.value.interface_profiles[item.name]?.role || 'unassigned'
    const managedLogical = managedLinkNames.value.has(item.name)
    return (['internal', 'lan', 'dmz', 'guest', 'iot'].includes(role) ||
      (role === 'unassigned' && managedLogical)) &&
      (!dhcpNetworks.value.some((scope) => scope.interface === item.name) ||
      dhcpNetworks.value.some((scope) => scope.id === dhcpForm.id && scope.interface === item.name))
  })
  .map((item) => ({
    value: item.name,
    label: item.name,
    description: overview.value.interface_profiles[item.name]?.display_name ||
      overview.value.interface_profiles[item.name]?.role.toUpperCase(),
  })))
const dhcpConfigured = computed(() => {
  return dhcpEnabledNetworks.value.some((scope) => scope.interface && scope.range_start &&
    scope.range_end && scope.netmask && scope.gateway)
})
const reservationScopeOptions = computed(() => dhcpNetworks.value.map((scope) => ({
  value: scope.id, label: scope.name,
  description: `${scope.interface} · ${scope.range_start} – ${scope.range_end}`,
})))
const physicalInterfaceOptions = computed(() => physicalInterfaces.value.map((item) => ({
  value: item.name, label: item.name,
  description: `${item.wireless ? 'Wi-Fi' : 'Cabeada'} · ${item.mac || item.kind}`,
})))
const selectedWirelessBridgeMembers = computed(() => bridgeMemberInterfaces.value.filter(
  (item) => item.wireless && managedInterfaceForm.members.includes(item.name),
))
const interfaceCounts = computed(() => {
  const nonLoopback = overview.value.interfaces.filter((item) => item.name !== 'lo')
  const roleCount = (roles: string[]) => nonLoopback.filter((item) =>
    roles.includes(overview.value.interface_profiles[item.name]?.role || 'unassigned')).length
  return {
    active: nonLoopback.filter((item) => item.status === 'up').length,
    wan: roleCount(['wan']), internal: roleCount(['internal', 'lan', 'dmz', 'guest', 'iot']),
    wireless: nonLoopback.filter((item) => item.wireless).length,
    wired: nonLoopback.filter((item) => !item.wireless && !['vlan', 'bridge', 'dummy'].includes(item.kind)).length,
    vlan: nonLoopback.filter((item) => item.kind === 'vlan').length,
    bridge: nonLoopback.filter((item) => item.kind === 'bridge').length,
    unassigned: roleCount(['unassigned']),
  }
})
const topologyWarnings = computed(() => {
  const warnings: string[] = []
  if (overview.value.mode === 'gateway') {
    if (interfaceCounts.value.wan === 0) warnings.push('Nenhuma WAN atribuída')
    if (interfaceCounts.value.internal === 0) warnings.push('Nenhuma LAN ou rede interna atribuída')
  }
  if (overview.value.interfaces.some((item) => item.rx_errors + item.tx_errors > 0)) {
    warnings.push('Há interfaces com erros RX/TX')
  }
  return warnings
})
const systemDefaultGateways = computed(() => defaultGateways.value.filter((route) => !route.gatewayID))

function selectTab(tab: NetworkTab) { activeTab.value = tab }
function updateRole(value: UiSelectValue) { interfaceForm.role = String(value) }
function updateAddressMode(value: UiSelectValue) {
  interfaceForm.addressMode = value === 'static' ? 'static' : value === 'none' ? 'none' : 'system'
}
function updateManagementAccess(value: UiSelectValue) {
  void setManagementAccess(value === 'wan-lan' ? 'wan-lan' : 'lan')
}
function updateManagedRole(value: UiSelectValue) { managedInterfaceForm.role = String(value) }
function updateManagedKind(value: UiSelectValue) {
  if (managedInterfaceForm.editing) return
  managedInterfaceForm.kind = value as 'vlan' | 'bridge' | 'dummy'
  managedInterfaceForm.members = []
  const primaryRole = overview.value.mode === 'gateway' ? 'internal' : 'host'
  managedInterfaceForm.role = value === 'dummy' ? 'unassigned' : primaryRole
	if (value === 'vlan' && managedInterfaceForm.parent) {
	  managedInterfaceForm.name = `${managedInterfaceForm.parent}.${managedInterfaceForm.vlanID}`
	}
}
function updateManagedParent(value: UiSelectValue) {
	const previousSuggestion = `${managedInterfaceForm.parent}.${managedInterfaceForm.vlanID}`
	const shouldUpdateName = !managedInterfaceForm.editing &&
	  (!managedInterfaceForm.name || managedInterfaceForm.name === managedInterfaceForm.parent || managedInterfaceForm.name === previousSuggestion)
	managedInterfaceForm.parent = String(value)
	if (shouldUpdateName) managedInterfaceForm.name = `${managedInterfaceForm.parent}.${managedInterfaceForm.vlanID}`
}
function updateManagedVLANID(event: Event) {
	const previousSuggestion = `${managedInterfaceForm.parent}.${managedInterfaceForm.vlanID}`
	const shouldUpdateName = !managedInterfaceForm.editing &&
	  (!managedInterfaceForm.name || managedInterfaceForm.name === managedInterfaceForm.parent || managedInterfaceForm.name === previousSuggestion)
	managedInterfaceForm.vlanID = Number((event.target as HTMLInputElement).value)
	if (shouldUpdateName) managedInterfaceForm.name = `${managedInterfaceForm.parent}.${managedInterfaceForm.vlanID}`
}
function toggleBridgeMember(name: string) {
  const members = managedInterfaceForm.members
  const index = members.indexOf(name)
  if (index >= 0) members.splice(index, 1)
  else members.push(name)
}
function updateRouteFamily(value: UiSelectValue) {
  routeForm.family = value as 'ipv4' | 'ipv6'
  routeForm.destination = ''
  routeForm.gateway = ''
}
function updateGatewayFamily(value: UiSelectValue) {
  gatewayForm.family = value as 'ipv4' | 'ipv6'
  gatewayForm.address = ''
}
function updateGatewayInterface(value: UiSelectValue) { gatewayForm.interface = String(value) }
function updateRouteInterface(value: UiSelectValue) { routeForm.interface = String(value) }
function updateDHCPInterface(value: UiSelectValue) {
  dhcpForm.interface = String(value)
  if (dhcpForm.id) return
  const cidr = overview.value.interfaces.find((item) => item.name === dhcpForm.interface)?.ipv4[0] || ''
  const defaults = dhcpDefaultsForCIDR(cidr)
  dhcpForm.gateway = defaults.gateway
  dhcpForm.rangeStart = defaults.rangeStart
  dhcpForm.rangeEnd = defaults.rangeEnd
  dhcpForm.netmask = defaults.netmask
}

function dhcpDefaultsForCIDR(cidr: string) {
  const [address = '', bitsText = ''] = cidr.split('/')
  const parts = address.split('.').map(Number)
  const bits = Number(bitsText)
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255) ||
      !Number.isInteger(bits) || bits < 8 || bits > 30) {
    return { gateway: address, rangeStart: '', rangeEnd: '', netmask: '255.255.255.0' }
  }
  const gateway = (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0
  const mask = (0xffffffff << (32 - bits)) >>> 0
  const network = (gateway & mask) >>> 0
  const broadcast = (network | (~mask >>> 0)) >>> 0
  let start = Math.max(network + 1, gateway + 1)
  let end = Math.min(broadcast - 1, start + 180)
  if (start > broadcast - 1) { start = network + 1; end = gateway - 1 }
  const text = (value: number) => `${(value >>> 24) & 255}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`
  return { gateway: address, rangeStart: start <= end ? text(start) : '',
    rangeEnd: start <= end ? text(end) : '', netmask: text(mask) }
}
function updateIPv6Mode(value: UiSelectValue) { dhcpForm.ipv6Mode = value as typeof dhcpForm.ipv6Mode }
function updateReservationScope(value: UiSelectValue) { reservationForm.scopeID = String(value) }
function updateReservationType(value: UiSelectValue) { reservationForm.deviceType = String(value) }
function updateDeviceType(value: UiSelectValue) { deviceForm.deviceType = String(value) }
function updateRouteFamilyFilter(value: UiSelectValue) { routeFamily.value = String(value) }
function updateRouteOrigin(value: UiSelectValue) { routeOrigin.value = String(value) }
function updateDeviceStatus(value: UiSelectValue) { deviceStatus.value = String(value); devicePage.value = 1 }
function updateDeviceSource(value: UiSelectValue) { deviceSource.value = String(value); devicePage.value = 1 }
function updateDeviceLimit(value: UiSelectValue) { deviceLimit.value = Number(value); devicePage.value = 1 }

function interfaceProfile(item: NetworkInterface) {
  if (item.name === 'lo') return { role: 'system', display_name: 'Loopback do sistema' }
  return overview.value.interface_profiles[item.name] || { role: 'unassigned', display_name: '' }
}
function roleLabel(role: string) {
  return ({ system: 'SISTEMA', host: 'HOST', wan: 'WAN', internal: 'INTERNA', lan: 'LAN', dmz: 'DMZ', guest: 'VISITANTES', iot: 'IOT', unassigned: 'SEM FUNÇÃO' } as Record<string, string>)[role] || role.toUpperCase()
}
function interfaceTitle(item: NetworkInterface) { return interfaceProfile(item).display_name || item.name }
function statusLabel(status: string) { return ({ up: 'Conectada', down: 'Desativada', 'no-carrier': 'Sem link' } as Record<string, string>)[status] || status }
function kindLabel(item: NetworkInterface) {
  if (item.name === 'lo') return 'loopback'
  if (item.kind === 'dummy') return 'loopback virtual'
  if (item.kind === 'bridge') return 'bridge'
  if (item.kind === 'vlan') return `VLAN ${item.vlan_id || ''}`.trim()
  return item.wireless ? 'Wi-Fi' : 'cabeada'
}
function managedLink(item: NetworkInterface) {
  return overview.value.configured_links.find((link) => link.name === item.name)
}
function interfaceIssues(item: NetworkInterface) {
  const issues: string[] = []
  const role = interfaceProfile(item).role
  if (item.name === 'lo') return issues
  if (!item.admin_up) issues.push('administrativamente desativada')
  else if (!item.carrier && !['bridge', 'dummy'].includes(item.kind)) issues.push('sem sinal/link físico')
  if (role === 'wan' && !item.default_ipv4 && !item.default_ipv6) issues.push('WAN sem rota padrão')
  if (['internal', 'lan', 'dmz', 'guest', 'iot'].includes(role) && !item.ipv4.length && !item.ipv6.length) issues.push('rede interna sem endereço')
  if (item.kind === 'vlan' && item.admin_up && item.rx_packets === 0) issues.push('nenhum quadro 802.1Q recebido nesta VLAN')
  if (item.rx_errors + item.tx_errors > 0) issues.push(`${item.rx_errors + item.tx_errors} erro(s) RX/TX`)
  if (role === 'unassigned') issues.push('papel não atribuído')
  return issues
}
function formatBytes(value: number) {
  if (!Number.isFinite(value) || value <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1)
  return `${(value / 1024 ** index).toLocaleString('pt-BR', { maximumFractionDigits: index ? 1 : 0 })} ${units[index]}`
}
function routeOriginLabel(route: RouteRow) {
  if (route.gatewayID) return 'GATEWAY SECENTRAL'
  if (route.managed) return 'SECENTRAL'
  return ({ kernel: 'KERNEL', dhcp: 'DHCP', boot: 'BOOT', static: 'ESTÁTICA' } as Record<string, string>)[route.protocol_name] || route.protocol_name.toUpperCase()
}
function gatewayStateLabel(state: string) {
  return ({ ready: 'Pronto', pending: 'Pendente', down: 'Sem link', disabled: 'Desativado' } as Record<string, string>)[state] || state
}
function gatewayStatePill(state: string) {
  return state === 'ready' ? 'pill-ok' : state === 'disabled' ? 'pill-gray' : 'pill-warn'
}
function neighborStateLabel(state?: string) {
  if (!state) return 'ainda não observado por ARP/NDP'
  return ({ reachable: 'vizinho alcançável', stale: 'vizinho conhecido', delay: 'validando vizinho',
    probe: 'sondando vizinho', permanent: 'vizinho permanente', noarp: 'sem ARP' } as Record<string, string>)[state] || state
}
function formatAgo(value?: string) {
  if (!value) return '—'
  const time = new Date(value).getTime(); if (!Number.isFinite(time) || time < 946684800000) return '—'
  const seconds = Math.max(0, Math.round((Date.now() - time) / 1000))
  if (seconds < 60) return 'agora'
  if (seconds < 3600) return `há ${Math.floor(seconds / 60)} min`
  if (seconds < 86400) return `há ${Math.floor(seconds / 3600)} h`
  return `há ${Math.floor(seconds / 86400)} d`
}
function expiryLabel(device: NetworkDevice) {
  if (device.source === 'reservation') return 'Reserva permanente'
  if (!device.expires_at) return 'Não informado'
  const time = new Date(device.expires_at).getTime()
  if (!Number.isFinite(time) || time < 946684800000) return 'Não informado'
  if (time <= Date.now()) return 'Lease expirado'
  const minutes = Math.ceil((time - Date.now()) / 60_000)
  if (minutes < 60) return `expira em ${minutes} min`
  if (minutes < 1440) return `expira em ${Math.ceil(minutes / 60)} h`
  return `expira em ${Math.ceil(minutes / 1440)} d`
}
function deviceName(device: NetworkDevice) { return device.custom_name || device.hostname || 'Sem hostname' }
function deviceTypeLabel(type: string) {
  return ({ generic: 'Genérico', network: 'Rede', windows: 'Windows', linux: 'Linux', android: 'Android',
    apple: 'Apple', camera: 'Câmera/DVR', printer: 'Impressora', virtual: 'Máquina virtual' } as Record<string, string>)[type] || type
}
function sourceLabel(source: string) { return ({ dhcp: 'lease DHCP', reservation: 'reserva', neighbor: 'vizinhança ARP/NDP' } as Record<string, string>)[source] || source }
function hasReservation(device: NetworkDevice) { return overview.value.dhcp.config.reservations.some((item) => item.mac.toLowerCase() === device.mac.toLowerCase()) }
function scopeName(id?: string) { return dhcpNetworks.value.find((scope) => scope.id === id)?.name || 'Rede não associada' }
function ipv6ModeLabel(mode: string) {
  return ({ off: 'IPv6 desligado', slaac: 'SLAAC / RA', stateless: 'SLAAC + DHCPv6', stateful: 'DHCPv6 stateful' } as Record<string, string>)[mode] || mode
}
function poolUsage(scope: (typeof dhcpNetworks.value)[number]) {
  const toNumber = (value: string) => value.split('.').reduce((total, part) => total * 256 + Number(part), 0)
  const capacity = Math.max(0, toNumber(scope.range_end) - toNumber(scope.range_start) + 1)
  const used = overview.value.devices.filter((device) => device.scope_id === scope.id && device.online && device.ipv4).length
  return { capacity, used, percent: capacity ? Math.min(100, Math.round(used / capacity * 100)) : 0 }
}
function scopeInterface(scope: (typeof dhcpNetworks.value)[number]) {
  return overview.value.interfaces.find((item) => item.name === scope.interface)
}
function scopeWaitingForTaggedTraffic(scope: (typeof dhcpNetworks.value)[number]) {
  const item = scopeInterface(scope)
  return item?.kind === 'vlan' && item.rx_packets === 0
}
</script>

<template>
  <div id="page-network" ref="pageRoot" class="page network-page" data-native-view="network">
    <header class="network-heading">
      <div>
        <h1>Rede</h1>
        <p>Interfaces, rotas do kernel e dispositivos da LAN em uma única central.</p>
        <p class="network-mode-note">
          <template v-if="overview.mode === 'host'">No modo Host, a descoberta IPv4/IPv6 permanece ativa, mas o servidor DHCP não pode ser habilitado.</template>
          <template v-else>Modo Gateway ativo: atribua os papéis WAN/LAN antes de ativar DHCP ou criar políticas entre redes.</template>
        </p>
      </div>
      <div class="network-heading-actions">
        <span :class="['pill', overview.mode === 'gateway' ? 'pill-warn' : 'pill-info']">{{ overview.mode.toUpperCase() }}</span>
        <span class="network-observed">Leitura: {{ formatAgo(overview.observed_at) }}</span>
        <button type="button" class="btn btn-ghost" :disabled="loading || busy" @click="loadOverview()">{{ loading ? 'Lendo kernel…' : 'Atualizar' }}</button>
      </div>
    </header>

    <div v-if="loadError" class="network-alert network-alert-error" role="alert">
      <span>{{ loadError }}</span><button type="button" class="btn btn-ghost" @click="loadOverview()">Tentar novamente</button>
    </div>

    <div class="tabs network-tabs" role="tablist" aria-label="Gerenciamento de rede">
      <button v-for="tab in ([['interfaces','Interfaces'],['routes','Rotas'],['dhcp','DHCP e Dispositivos']] as const)" :key="tab[0]" type="button"
        :class="['tab', { active: activeTab === tab[0] }]" role="tab" :aria-selected="activeTab === tab[0]" @click="selectTab(tab[0])">{{ tab[1] }}</button>
    </div>

    <section v-show="activeTab === 'interfaces'" class="network-section">
      <div class="stats-strip network-stats">
        <template v-if="overview.mode === 'gateway'">
          <div class="stat-cell"><div class="stat-label">WAN</div><div class="stat-val">{{ loaded ? interfaceCounts.wan : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">Redes internas</div><div class="stat-val ok">{{ loaded ? interfaceCounts.internal : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">VLANs</div><div class="stat-val">{{ loaded ? interfaceCounts.vlan : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">Bridges</div><div class="stat-val">{{ loaded ? interfaceCounts.bridge : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">Sem função</div><div :class="['stat-val',{ warn: interfaceCounts.unassigned > 0 }]">{{ loaded ? interfaceCounts.unassigned : '—' }}</div></div>
        </template>
        <template v-else>
          <div class="stat-cell"><div class="stat-label">Ativas</div><div class="stat-val ok">{{ loaded ? interfaceCounts.active : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">Cabeadas</div><div class="stat-val">{{ loaded ? interfaceCounts.wired : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">Wi-Fi</div><div class="stat-val">{{ loaded ? interfaceCounts.wireless : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">Bridges</div><div class="stat-val">{{ loaded ? interfaceCounts.bridge : '—' }}</div></div>
          <div class="stat-cell"><div class="stat-label">VLANs</div><div class="stat-val">{{ loaded ? interfaceCounts.vlan : '—' }}</div></div>
        </template>
        <div class="stat-cell"><div class="stat-label">Diagnóstico</div><div :class="['stat-val',{ warn: topologyWarnings.length > 0 }]">{{ loaded ? topologyWarnings.length : '—' }}</div></div>
      </div>
      <div class="network-interface-context">
        <div>
          <span class="network-context-eyebrow">{{ overview.mode === 'gateway' ? 'TOPOLOGIA DE BORDA' : 'PROTEÇÃO LOCAL' }}</span>
          <strong>{{ overview.mode === 'gateway' ? 'WAN, LANs e segmentos' : 'Interfaces do host e bridges' }}</strong>
          <p v-if="overview.mode === 'gateway'">Atribua WAN à saída externa e LAN/DMZ/Visitantes/IoT aos segmentos internos. VLAN, bridge e loopback virtual são persistidos pelo SECENTRAL.</p>
          <p v-else>Gerencie interfaces cabeadas e Wi-Fi existentes, crie bridges para VMs/containers e use VLANs quando precisar de segmentação local.</p>
        </div>
        <div class="network-context-groups">
          <span v-for="warning in topologyWarnings" :key="warning" class="network-context-warning">{{ warning }}</span>
          <span v-if="loaded && !topologyWarnings.length" class="network-context-ok">Topologia sem alertas imediatos</span>
        </div>
      </div>
      <div v-if="overview.mode === 'gateway'" class="network-management-access">
        <div>
          <span class="network-context-eyebrow">ACESSO ADMINISTRATIVO</span>
          <strong>Interfaces permitidas para o painel HTTPS</strong>
          <p>A opção WAN + LAN é útil para provisionamento e administração pela rede upstream. NAT ou CGNAT antes do SECENTRAL ainda exige encaminhamento externo.</p>
        </div>
        <div class="network-management-access-control">
          <UiSelect :model-value="managementAccess" :options="managementAccessOptions" aria-label="Acesso ao painel administrativo" :disabled="busy" @update:model-value="updateManagementAccess" />
          <span v-if="managementAccess === 'wan-lan'" class="network-context-warning">Painel alcançável também pela WAN</span>
          <span v-else class="network-context-ok">Painel restrito à LAN</span>
        </div>
      </div>
      <div class="toolbar network-toolbar">
        <button type="button" class="btn btn-primary" :disabled="busy" @click="openManagedInterface(overview.mode === 'host' ? 'bridge' : 'vlan')">{{ overview.mode === 'host' ? '+ Nova bridge' : '+ Nova rede/interface' }}</button>
        <button type="button" class="btn btn-ghost" :disabled="busy || physicalInterfaces.length === 0" @click="openManagedInterface('vlan')">+ VLAN</button>
        <button v-if="overview.mode === 'gateway'" type="button" class="btn btn-ghost" :disabled="busy" @click="openManagedInterface('bridge')">+ Bridge</button>
        <button type="button" class="btn btn-ghost" :disabled="busy" @click="openManagedInterface('dummy')">+ Loopback virtual</button>
        <input v-model="interfaceSearch" type="search" class="toolbar-search" placeholder="Filtrar por interface, papel, IP ou MAC…" aria-label="Filtrar interfaces" />
      </div>
      <div class="network-interface-grid">
        <article v-for="item in visibleInterfaces" :key="item.name" :class="['card','network-interface-card',`is-${item.status}`]">
          <div class="card-header network-interface-header">
            <div class="network-interface-identity">
              <span :class="['nav-dot', { red: item.status === 'down', amber: item.status === 'no-carrier' }]"></span>
              <div><div class="network-interface-title">{{ interfaceTitle(item) }} <span v-if="interfaceTitle(item) !== item.name" class="num">{{ item.name }}</span></div>
                <div class="network-interface-sub">{{ kindLabel(item) }}<template v-if="item.parent"> · pai {{ item.parent }}</template><template v-if="item.master"> · membro de {{ item.master }}</template></div></div>
            </div>
            <div class="network-interface-badges"><span :class="['pill', interfaceProfile(item).role === 'wan' ? 'pill-warn' : interfaceProfile(item).role === 'lan' ? 'pill-info' : 'pill-gray']">{{ roleLabel(interfaceProfile(item).role) }}</span>
              <span :class="['pill', item.status === 'up' ? 'pill-ok' : item.status === 'no-carrier' ? 'pill-warn' : 'pill-err']">{{ statusLabel(item.status) }}</span></div>
          </div>
          <div class="card-body">
            <div v-if="interfaceIssues(item).length" class="network-interface-diagnostics"><span v-for="issue in interfaceIssues(item)" :key="issue">{{ issue }}</span></div>
            <div class="network-address-stack"><div><span>IPv4</span><div v-if="item.ipv4.length" class="network-addresses"><code v-for="address in item.ipv4" :key="address">{{ address }}</code></div><em v-else>Não atribuído</em></div>
              <div><span>IPv6</span><div v-if="item.ipv6.length" class="network-addresses"><code v-for="address in item.ipv6" :key="address">{{ address }}</code></div><em v-else>Não observado</em></div></div>
            <div class="network-interface-facts">
              <div><span>MAC</span><strong class="num">{{ item.mac || '—' }}</strong></div><div><span>MTU</span><strong class="num">{{ item.mtu }}</strong></div>
              <div><span>Velocidade</span><strong class="num">{{ item.speed_mbps ? `${item.speed_mbps} Mb/s${item.duplex ? ` · ${item.duplex}` : ''}` : 'não informada' }}</strong></div><div><span>Driver</span><strong class="num">{{ item.driver || (item.kind === 'vlan' ? '8021q' : item.kind) }}</strong></div>
              <div><span>Rotas</span><strong class="num">{{ item.route_count }}</strong></div><div><span>Pacotes RX/TX</span><strong class="num">{{ item.rx_packets }} / {{ item.tx_packets }}</strong></div>
              <div><span>Recebido</span><strong class="num network-rx">{{ formatBytes(item.rx_bytes) }}</strong></div><div><span>Enviado</span><strong class="num network-tx">{{ formatBytes(item.tx_bytes) }}</strong></div>
              <div><span>Erros RX/TX</span><strong :class="['num',{ 'network-error-value': item.rx_errors + item.tx_errors > 0 }]">{{ item.rx_errors }} / {{ item.tx_errors }}</strong></div><div><span>Gateway</span><strong class="num">{{ [item.default_ipv4 && 'IPv4', item.default_ipv6 && 'IPv6'].filter(Boolean).join(' + ') || '—' }}</strong></div>
            </div>
          </div>
          <footer class="network-card-actions">
            <span class="network-management-source">{{ managedLinkNames.has(item.name) ? 'Gerenciada pelo SECENTRAL' : item.name === 'lo' ? 'Protegida pelo kernel' : 'Descoberta do sistema' }}</span>
            <button v-if="item.name !== 'lo'" type="button" class="btn btn-ghost" :disabled="busy" @click="managedLink(item) ? openManagedInterface(undefined, item.name) : openInterface(item.name)">Configurar</button>
            <button v-if="managedLink(item)" type="button" class="btn btn-danger" :disabled="busy" @click="removeManagedInterface(item.name, item.kind)">Remover</button>
          </footer>
        </article>
      </div>
      <div v-if="loaded && !visibleInterfaces.length" class="network-empty">Nenhuma interface corresponde ao filtro.</div>
    </section>

    <section v-show="activeTab === 'routes'" class="network-section">
      <div class="stats-strip network-stats">
        <div class="stat-cell"><div class="stat-label">Rotas do kernel</div><div class="stat-val">{{ loaded ? overview.kernel_routes.length : '—' }}</div></div>
        <div class="stat-cell"><div class="stat-label">Rotas estáticas</div><div class="stat-val">{{ loaded ? overview.managed_routes.length : '—' }}</div></div>
        <div class="stat-cell"><div class="stat-label">Gateways gerenciados</div><div class="stat-val">{{ loaded ? overview.managed_gateways.length : '—' }}</div><div class="network-stat-sub">{{ overview.gateway_status.filter(item => item.state === 'ready').length }} prontos</div></div>
        <div class="stat-cell"><div class="stat-label">Padrões observados</div><div class="stat-val">{{ loaded ? defaultGateways.length : '—' }}</div></div>
        <div class="stat-cell"><div class="stat-label">Atenção</div><div :class="['stat-val',{ warn: routeWarnings + gatewayWarnings > 0 }]">{{ loaded ? routeWarnings + gatewayWarnings : '—' }}</div></div>
      </div>
      <div class="network-route-section-title">
        <div><strong>Gateways gerenciados</strong><span>Estado baseado no link, rota instalada e vizinhança ARP/NDP.</span></div>
        <button type="button" class="btn btn-primary" :disabled="busy" @click="openGateway()">{{ overview.mode === 'gateway' ? '+ Novo gateway' : '+ Gateway alternativo' }}</button>
      </div>
      <div class="network-managed-gateway-grid">
        <article v-for="gateway in overview.gateway_status" :key="gateway.id" :class="['card','network-managed-gateway-card',`is-${gateway.state}`]">
          <div class="network-managed-gateway-head">
            <div><span :class="['nav-dot', gateway.state === 'ready' ? '' : gateway.state === 'disabled' ? 'gray' : 'amber']"></span><div><strong>{{ gateway.name }}</strong><span>{{ gateway.description || 'Gateway padrão gerenciado' }}</span></div></div>
            <div><span :class="['pill', gateway.family === 'ipv6' ? 'pill-info' : 'pill-gray']">{{ gateway.family.toUpperCase() }}</span><span :class="['pill',gatewayStatePill(gateway.state)]">{{ gatewayStateLabel(gateway.state) }}</span></div>
          </div>
          <div class="network-managed-gateway-body">
            <div><span>Próximo salto</span><code>{{ gateway.address }}</code></div>
            <div><span>Interface</span><code>{{ gateway.interface }}</code></div>
            <div><span>Prioridade</span><strong>métrica {{ gateway.metric }}</strong></div>
            <div><span>Kernel</span><strong>{{ gateway.installed ? 'rota instalada' : gateway.enabled ? 'rota ausente' : 'não aplicada' }}</strong></div>
          </div>
          <div class="network-gateway-evidence"><span>{{ neighborStateLabel(gateway.neighbor_state) }}</span><span v-if="gateway.issues.length">{{ gateway.issues.join(' · ') }}</span></div>
          <footer class="network-card-actions"><span class="network-management-source">SECENTRAL · rota padrão {{ gateway.family.toUpperCase() }}</span><button type="button" class="btn btn-ghost" :disabled="busy" @click="openGateway(gateway.id)">Configurar</button><button type="button" class="btn btn-danger" :disabled="busy" @click="removeGateway(gateway.id, gateway.name)">Remover</button></footer>
        </article>
        <div v-if="loaded && !overview.gateway_status.length" class="network-gateway-empty">Nenhum gateway é controlado pelo SECENTRAL. As rotas padrão detectadas abaixo continuam sob responsabilidade do sistema.</div>
      </div>
      <div v-if="systemDefaultGateways.length" class="network-system-gateways">
        <span>Rotas padrão externas ao SECENTRAL</span>
        <div class="network-gateway-grid">
          <article v-for="gateway in systemDefaultGateways" :key="gateway.id" class="network-gateway-card"><div><span :class="['pill', gateway.family === 'ipv6' ? 'pill-info' : 'pill-gray']">{{ gateway.family.toUpperCase() }}</span><strong>{{ gateway.gateway || 'Diretamente conectada' }}</strong></div><div><span>{{ gateway.interface }}</span><span>métrica {{ gateway.metric }}</span><span>{{ routeOriginLabel(gateway) }}</span></div></article>
        </div>
      </div>
      <div v-if="loaded && !defaultGateways.length" class="network-alert network-alert-warn">Nenhuma rota padrão foi detectada. A máquina pode estar sem saída para outras redes.</div>
      <div class="network-route-section-title network-static-route-title"><div><strong>Rotas estáticas e tabela do kernel</strong><span>O SECENTRAL não remove rotas pertencentes ao DHCP ou ao sistema operacional.</span></div></div>
      <div class="toolbar network-toolbar network-filter-toolbar">
        <button type="button" class="btn btn-ghost" :disabled="busy" @click="openRoute()">+ Nova rota estática</button>
        <UiSelect :model-value="routeFamily" :options="familyOptions" compact aria-label="Filtrar família" @update:model-value="updateRouteFamilyFilter" />
        <UiSelect :model-value="routeOrigin" :options="routeOriginOptions" compact aria-label="Filtrar origem" @update:model-value="updateRouteOrigin" />
        <input v-model="routeSearch" type="search" class="toolbar-search" placeholder="Destino, gateway ou interface…" aria-label="Filtrar rotas" />
      </div>
      <div class="card network-table-card"><div class="network-table-scroll"><table class="tbl network-route-table"><thead><tr><th>Estado</th><th>Destino</th><th>Gateway</th><th>Interface</th><th>Métrica</th><th>Origem</th><th>Diagnóstico</th><th></th></tr></thead>
        <tbody><tr v-for="route in visibleRoutes" :key="`${route.id}-${route.configID || route.gatewayID || ''}`" :class="{ 'network-row-muted': !route.active }"><td><span :class="['nav-dot', route.active ? '' : 'amber']"></span></td><td><span :class="['pill', route.family === 'ipv6' ? 'pill-info' : 'pill-gray']">{{ route.family.toUpperCase() }}</span> <code>{{ route.destination }}</code><div v-if="route.description || route.gatewayName" class="network-cell-sub">{{ route.description || route.gatewayName }}</div></td><td><code>{{ route.gateway || 'on-link' }}</code></td><td><code>{{ route.interface || '—' }}</code></td><td class="num">{{ route.metric }}</td><td><span :class="['pill', route.managed ? 'pill-ok' : 'pill-gray']">{{ routeOriginLabel(route) }}</span><div class="network-cell-sub">tabela {{ route.table }}</div></td><td><span v-if="route.issues.length" class="network-route-issue">{{ route.issues.join(' · ') }}</span><span v-else class="network-route-ok">coerente</span></td><td class="network-actions-cell"><button v-if="route.gatewayID" type="button" class="btn btn-ghost" :disabled="busy" @click="openGateway(route.gatewayID)">Gateway</button><template v-else><button v-if="route.configID" type="button" class="btn btn-ghost" :disabled="busy" @click="openRoute(route)">Editar</button><button v-if="route.configID" type="button" class="btn btn-danger" :disabled="busy" @click="removeRoute(route)">×</button></template></td></tr>
          <tr v-if="loaded && !visibleRoutes.length"><td colspan="8" class="network-empty-cell">Nenhuma rota corresponde aos filtros.</td></tr></tbody></table></div></div>
    </section>

    <section v-show="activeTab === 'dhcp'" class="network-section">
      <div class="stats-strip network-stats">
        <div class="stat-cell"><div class="stat-label">Servidor</div><div :class="['stat-val', overview.dhcp.service_status === 'active' ? 'ok' : '']">{{ overview.dhcp.service_status || '—' }}</div></div>
        <div class="stat-cell"><div class="stat-label">Redes / VLANs</div><div class="stat-val">{{ loaded ? dhcpNetworks.length : '—' }}</div><div class="network-stat-sub">{{ dhcpEnabledNetworks.length }} habilitadas</div></div>
        <div class="stat-cell"><div class="stat-label">Dispositivos</div><div class="stat-val">{{ loaded ? overview.device_stats.total : '—' }}</div><div class="network-stat-sub">{{ overview.device_stats.online || 0 }} online</div></div>
        <div class="stat-cell"><div class="stat-label">Com IPv6</div><div class="stat-val">{{ loaded ? overview.device_stats.ipv6 : '—' }}</div></div>
        <div class="stat-cell"><div class="stat-label">Reservas</div><div class="stat-val">{{ loaded ? overview.dhcp.config.reservations.length : '—' }}</div></div>
      </div>
      <div v-if="overview.mode === 'host'" class="network-alert network-alert-info"><span><strong>Inventário leve ativo.</strong> O SECENTRAL agrupa vizinhos ARP/NDP por interface, bridge ou VLAN e mantém IPv4/IPv6 observados. O servidor DHCP permanece exclusivo do modo Gateway.</span></div>
      <div v-else class="network-alert network-alert-info network-dhcp-service-bar"><span><strong>dnsmasq isolado.</strong> Cada LAN/VLAN possui pool próprio. A VLAN é definida pela interface, porta do switch ou SSID; uma reserva não move o dispositivo entre VLANs.</span><button type="button" :class="['btn', overview.dhcp.config.enabled ? 'btn-danger' : 'btn-success']" :disabled="busy || (!overview.dhcp.config.enabled && !dhcpEnabledNetworks.length)" @click="toggleDHCPService">{{ overview.dhcp.config.enabled ? 'Desativar servidor' : 'Ativar servidor' }}</button></div>

      <div class="network-route-section-title"><div><strong>Dispositivos e leases</strong><span>Correlação de ARP/NDP, leases e identificação manual.</span></div><button v-if="overview.mode === 'gateway'" type="button" class="btn btn-ghost" :disabled="busy || !dhcpConfigured" @click="openReservation()">+ Reserva manual</button></div>
      <div class="toolbar network-toolbar network-filter-toolbar"><UiSelect :model-value="deviceStatus" :options="deviceStatusOptions" compact aria-label="Filtrar presença" @update:model-value="updateDeviceStatus" /><UiSelect :model-value="deviceSource" :options="deviceSourceOptions" compact aria-label="Filtrar detecção" @update:model-value="updateDeviceSource" /><input v-model="deviceSearch" type="search" class="toolbar-search" placeholder="Nome, IP, IPv6, MAC, fabricante…" aria-label="Filtrar dispositivos" @input="devicePage = 1" /></div>
      <div class="card network-table-card"><div class="network-table-scroll"><table class="tbl network-device-table"><thead><tr><th>Dispositivo</th><th>IPv4 / IPv6</th><th>MAC / fabricante</th><th>Rede / VLAN</th><th>Detecção</th><th>Última atividade</th><th></th></tr></thead><tbody><tr v-for="device in paginatedDevices" :key="device.mac" :class="{ 'network-row-muted': !device.online }"><td><div class="network-device-name"><span :class="['nav-dot', device.online ? '' : 'gray']"></span><div><strong>{{ deviceName(device) }}</strong><span>{{ deviceTypeLabel(device.device_type) }}</span></div></div></td><td><code>{{ device.ipv4 || 'IPv4 não observado' }}</code><div v-if="device.ipv6.length" class="network-ipv6-list"><code v-for="address in device.ipv6" :key="address">{{ address }}</code></div><div v-else class="network-cell-sub">IPv6 não observado</div></td><td><code>{{ device.mac }}</code><div class="network-cell-sub">{{ device.vendor || 'Fabricante desconhecido' }}</div></td><td><strong>{{ device.network_name || device.interface || '—' }}</strong><div class="network-cell-sub">{{ device.vlan_id ? `VLAN ${device.vlan_id} · ` : '' }}{{ device.interface || scopeName(device.scope_id) }} · {{ device.address_mode === 'reserved' ? 'reservado' : 'dinâmico/observado' }}</div></td><td><span :class="['pill', device.confidence === 'high' ? 'pill-ok' : device.confidence === 'medium' ? 'pill-info' : 'pill-warn']">{{ device.confidence === 'high' ? 'alta' : device.confidence === 'medium' ? 'média' : 'baixa' }}</span><div class="network-cell-sub">{{ sourceLabel(device.source) }}</div></td><td><strong>{{ formatAgo(device.last_seen) }}</strong><div class="network-cell-sub">{{ expiryLabel(device) }}</div></td><td class="network-actions-cell"><button type="button" class="btn btn-ghost" :disabled="busy" @click="openDevice(device)">Identificar</button><button v-if="overview.mode === 'gateway' && dhcpConfigured && device.ipv4 && !hasReservation(device)" type="button" class="btn btn-ghost" :disabled="busy" @click="openReservation(device)">Reservar</button><button v-if="!device.online" type="button" class="btn btn-danger" :disabled="busy" @click="removeDevice(device)">×</button></td></tr><tr v-if="loaded && !paginatedDevices.length"><td colspan="7" class="network-empty-cell">Nenhum dispositivo unicast corresponde aos filtros. Multicast e grupos de protocolo são descartados automaticamente.</td></tr></tbody></table></div><footer class="network-pagination"><span>{{ filteredDevices.length }} dispositivo(s)</span><div><button type="button" class="btn btn-ghost" :disabled="devicePage <= 1" @click="devicePage--">‹</button><span class="num">{{ devicePage }} / {{ devicePages }}</span><button type="button" class="btn btn-ghost" :disabled="devicePage >= devicePages" @click="devicePage++">›</button><UiSelect :model-value="deviceLimit" :options="pageLimitOptions" compact aria-label="Itens por página" @update:model-value="updateDeviceLimit" /></div></footer></div>
      <div v-if="overview.dhcp.config.reservations.length" class="card network-reservations"><div class="card-header"><span class="card-title">Reservas DHCP</span><span class="network-card-help">IPv4 por MAC/Client ID; IPv6 por DUID</span></div><div class="network-table-scroll"><table class="tbl"><thead><tr><th>Dispositivo</th><th>Rede / VLAN</th><th>IPv4 / IPv6</th><th>Identificador</th><th>Observação</th><th></th></tr></thead><tbody><tr v-for="reservation in overview.dhcp.config.reservations" :key="reservation.id"><td>{{ reservation.hostname || 'Sem hostname' }}<div class="network-cell-sub">{{ deviceTypeLabel(reservation.device_type || 'generic') }}</div></td><td>{{ scopeName(reservation.scope_id) }}</td><td><code>{{ reservation.ipv4 }}</code><div v-if="reservation.ipv6" class="network-cell-sub"><code>{{ reservation.ipv6 }}</code></div></td><td><code>{{ reservation.mac }}</code><div v-if="reservation.duid" class="network-cell-sub">DUID {{ reservation.duid }}</div></td><td>{{ reservation.comment || '—' }}</td><td class="network-actions-cell"><button type="button" class="btn btn-danger" :disabled="busy" @click="removeReservation(reservation.id)">Excluir</button></td></tr></tbody></table></div></div>

      <div class="network-route-section-title"><div><strong>Redes e pools DHCP</strong><span>Um escopo por LAN, DMZ, Visitantes, IoT ou VLAN.</span></div><button v-if="overview.mode === 'gateway'" type="button" class="btn btn-primary" :disabled="busy || !dhcpInterfaceOptions.length" @click="openDHCP()">+ Nova rede DHCP</button></div>
      <div class="network-dhcp-scope-grid">
        <article v-for="scope in dhcpNetworks" :key="scope.id" :class="['card','network-dhcp-scope',{ 'is-disabled': !scope.enabled }]"><div class="network-dhcp-scope-head"><div><strong>{{ scope.name }}</strong><span>{{ scope.interface }} · {{ overview.interface_profiles[scope.interface]?.role?.toUpperCase() || 'INTERFACE' }}</span></div><div class="network-dhcp-scope-state"><span v-if="scopeWaitingForTaggedTraffic(scope)" class="pill pill-warn">SEM TRÁFEGO 802.1Q</span><span :class="['pill', scope.enabled ? 'pill-ok' : 'pill-gray']">{{ scope.enabled ? 'ATIVA' : 'DESATIVADA' }}</span></div></div><div v-if="scopeWaitingForTaggedTraffic(scope)" class="network-vlan-delivery-warning">O pool está pronto, mas nenhum pacote marcado chegou. Configure VLAN {{ scopeInterface(scope)?.vlan_id }} no cliente ou use uma porta access dessa VLAN no switch/AP.</div><div class="network-dhcp-pool"><div><span>Pool IPv4</span><code>{{ scope.range_start }} – {{ scope.range_end }}</code></div><div class="network-pool-meter"><span :style="{ width: `${poolUsage(scope).percent}%` }"></span></div><small>{{ poolUsage(scope).used }} observado(s) de {{ poolUsage(scope).capacity }} · {{ poolUsage(scope).percent }}%</small></div><div class="network-dhcp-scope-facts"><div><span>Gateway</span><code>{{ scope.gateway }}</code></div><div><span>DNS</span><code>{{ (scope.dns || []).join(', ') || scope.gateway }}</code></div><div><span>IPv6</span><strong>{{ ipv6ModeLabel(scope.ipv6_mode) }}</strong></div><div><span>Lease</span><strong>{{ scope.lease_time_minutes }} min</strong></div></div><footer v-if="overview.mode === 'gateway'" class="network-card-actions"><button type="button" class="btn btn-ghost" :disabled="busy" @click="openDHCP(scope.id)">Editar</button><button type="button" class="btn btn-ghost" :disabled="busy" @click="toggleDHCPScope(scope)">{{ scope.enabled ? 'Desativar' : 'Ativar' }}</button><button type="button" class="btn btn-danger" :disabled="busy" @click="removeDHCPScope(scope)">Excluir</button></footer></article>
        <div v-if="loaded && !dhcpNetworks.length" class="network-gateway-empty">Nenhuma rede DHCP configurada. Crie a LAN/VLAN em Interfaces e associe um pool aqui.</div>
      </div>

      <div class="network-route-section-title"><div><strong>Mapa das redes observadas</strong><span>Topologia lógica passiva por interface ou VLAN, sem varredura ativa.</span></div></div>
      <div class="network-dhcp-topology">
        <article v-for="node in dhcpTopology" :key="node.interface.name" class="card network-topology-card"><div class="network-topology-head"><div><span :class="['nav-dot', node.interface.status === 'up' ? '' : 'gray']"></span><strong>{{ node.scope?.name || interfaceTitle(node.interface) }}</strong></div><span class="pill pill-info">{{ node.interface.kind === 'vlan' ? `VLAN ${node.interface.vlan_id}` : node.interface.name }}</span></div><div class="network-topology-flow"><div><strong>{{ node.online }}</strong><span>online</span></div><span>→</span><div><strong>{{ node.devices }}</strong><span>observados</span></div><span>→</span><div><strong>{{ node.reserved }}</strong><span>reservados</span></div></div><div class="network-topology-meta"><span>{{ node.ipv6 }} com IPv6</span><span>{{ node.scope ? `${node.scope.range_start} – ${node.scope.range_end}` : 'Sem pool DHCP' }}</span></div></article>
        <div v-if="loaded && !dhcpTopology.length" class="network-gateway-empty">Nenhuma rede interna ou dispositivo unicast foi observado ainda.</div>
      </div>
    </section>

    <div v-if="modal" class="network-modal-backdrop" role="dialog" aria-modal="true" @click.self="closeModal" @keydown.esc="closeModal">
      <form v-if="modal === 'interface'" class="network-modal" @submit.prevent="submitInterface"><div class="network-modal-title">Configurar interface <code>{{ interfaceForm.name }}</code></div><p><template v-if="overview.mode === 'gateway'">Atribua WAN à saída externa ou um papel interno à LAN/DMZ. </template><template v-else>Use o papel Host para a conexão principal desta máquina. </template>Alterar endereços ou estado administrativo pode interromper esta sessão.</p>
        <div class="network-form-grid"><label class="network-field"><span>Nome amigável</span><input ref="primaryModalInput" v-model="interfaceForm.displayName" type="text" placeholder="Ex.: LAN Administrativa" /></label><label class="network-field"><span>Papel da interface</span><UiSelect :model-value="interfaceForm.role" :options="contextualRoleOptions" @update:model-value="updateRole" /></label><label class="network-field"><span>MTU</span><input v-model.number="interfaceForm.mtu" type="number" min="576" max="65535" /></label><label class="network-check"><input v-model="interfaceForm.adminUp" type="checkbox" /><span>Interface administrativamente ativa</span></label>
          <label class="network-field network-field-wide"><span>Gerenciamento de endereços</span><UiSelect :model-value="interfaceForm.addressMode" :options="addressModeOptions" @update:model-value="updateAddressMode" /><small>Use Somente L2 na interface física quando ela transportar VLANs sem manter uma rede nativa/sem tag.</small></label>
          <template v-if="interfaceForm.addressMode === 'static'"><label class="network-field"><span>IPv4 estático (CIDR)</span><input v-model="interfaceForm.ipv4" type="text" placeholder="192.168.1.1/24" required /><small>Separe múltiplos prefixos por vírgula.</small></label><label class="network-field"><span>IPv6 estático (opcional)</span><input v-model="interfaceForm.ipv6" type="text" placeholder="fd00:1::1/64" /><small>Link-local IPv6 continua preservado automaticamente.</small></label><div class="network-alert network-alert-warn network-inline-note"><span><strong>Atenção:</strong> ao salvar, os endereços globais atuais desta interface serão reconciliados com esta lista. Confirme que o novo IP continuará alcançável antes de aplicar remotamente.</span></div></template>
          <div v-else-if="interfaceForm.addressMode === 'none'" class="network-alert network-alert-info network-inline-note"><span>O link físico permanecerá ativo para transportar VLANs, mas o SECENTRAL removerá endereços globais e a rede sem tag desta interface.</span></div><div v-else class="network-alert network-alert-info network-inline-note"><span>Endereçamento permanece sob Netplan, NetworkManager, systemd-networkd ou outro gerenciador do host. Papel, estado e MTU continuam controlados pelo SECENTRAL.</span></div></div><div v-if="formError" class="network-form-error">{{ formError }}</div><div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Aplicando…' : 'Salvar interface' }}</button></div></form>

      <form v-else-if="modal === 'managed-interface'" class="network-modal network-modal-wide" @submit.prevent="submitManagedInterface">
        <div class="network-modal-title">{{ managedInterfaceForm.editing ? 'Configurar interface lógica' : 'Nova interface lógica' }}</div>
        <p v-if="managedInterfaceForm.kind === 'bridge'">A bridge pode ficar vazia para receber interfaces TAP de VMs ou unir links existentes na camada 2. Ela não cria automaticamente uma rede NAT.</p>
        <p v-else-if="managedInterfaceForm.kind === 'vlan'">A VLAN cria um segmento 802.1Q sobre uma interface física. O ID e a interface pai ficam fixos após a criação.</p>
        <p v-else>O loopback virtual usa uma interface Linux dummy persistente. Ele é adequado para IPs estáveis de serviços, testes e roteamento.</p>
        <div class="network-form-grid network-form-two">
          <label class="network-field"><span>Tipo</span><UiSelect :model-value="managedInterfaceForm.kind" :options="linkTypeOptions" :disabled="managedInterfaceForm.editing" @update:model-value="updateManagedKind" /></label>
          <label class="network-field"><span>Nome da interface</span><input ref="primaryModalInput" v-model="managedInterfaceForm.name" type="text" :disabled="managedInterfaceForm.editing" :placeholder="managedInterfaceForm.kind === 'bridge' ? 'br-lan' : managedInterfaceForm.kind === 'vlan' ? 'enp2s0.20' : 'lo-servicos'" required /></label>
          <label class="network-field"><span>Nome amigável</span><input v-model="managedInterfaceForm.displayName" type="text" placeholder="Ex.: LAN Administrativa" /></label>
          <label class="network-field"><span>Papel na proteção</span><UiSelect :model-value="managedInterfaceForm.role" :options="contextualRoleOptions" @update:model-value="updateManagedRole" /></label>
          <template v-if="managedInterfaceForm.kind === 'vlan'">
            <label class="network-field"><span>Interface pai</span><UiSelect :model-value="managedInterfaceForm.parent" :options="physicalInterfaceOptions" :disabled="managedInterfaceForm.editing" @update:model-value="updateManagedParent" /></label>
            <label class="network-field"><span>VLAN ID</span><input :value="managedInterfaceForm.vlanID" type="number" min="1" max="4094" :disabled="managedInterfaceForm.editing" required @input="updateManagedVLANID" /><small>O nome sugerido combina a interface pai e o ID, por exemplo {{ managedInterfaceForm.parent }}.{{ managedInterfaceForm.vlanID }}.</small></label>
            <div class="network-alert network-alert-info network-inline-note network-vlan-note"><span><strong>Entrega 802.1Q:</strong> o SECENTRAL cria e persiste a interface marcada diretamente no kernel. No NetworkManager ela aparece como “connected (externally)”, o que é esperado. O equipamento remoto deve marcar esta VLAN ou estar em uma porta access correspondente; uma conexão Ethernet sem tag permanece na LAN principal.</span></div>
          </template>
          <div v-if="managedInterfaceForm.kind === 'bridge'" class="network-field network-check-span">
            <span>Interfaces membros</span>
            <div class="network-member-grid">
              <label v-for="member in bridgeMemberInterfaces" :key="member.name" :class="['network-member-option',{ selected: managedInterfaceForm.members.includes(member.name) }]">
                <input type="checkbox" :checked="managedInterfaceForm.members.includes(member.name)" @change="toggleBridgeMember(member.name)" />
                <span><strong>{{ member.name }}</strong><small>{{ member.wireless ? 'Wi-Fi' : kindLabel(member) }} · {{ member.status }}</small></span>
              </label>
              <span v-if="!bridgeMemberInterfaces.length" class="network-member-empty">Nenhuma interface elegível foi detectada.</span>
            </div>
            <div v-if="selectedWirelessBridgeMembers.length" class="network-alert network-alert-info network-inline-note">
              <span>Wi-Fi em modo cliente pode exigir suporte a 4-address/WDS para participar de uma bridge transparente. O SECENTRAL aplicará a bridge, mas o driver ou ponto de acesso pode recusá-la.</span>
            </div>
          </div>
          <label class="network-field"><span>IPv4 estático em CIDR</span><textarea v-model="managedInterfaceForm.ipv4" rows="2" placeholder="192.168.10.1/24"></textarea><small>Use um endereço do gateway, como 10.77.20.1/24; 10.77.20.0/24 é o endereço da rede.</small></label>
          <label class="network-field"><span>IPv6 estático em CIDR</span><textarea v-model="managedInterfaceForm.ipv6" rows="2" placeholder="2001:db8:10::1/64"></textarea><small>O link-local IPv6 é mantido automaticamente.</small></label>
          <label class="network-field"><span>MTU</span><input v-model.number="managedInterfaceForm.mtu" type="number" min="576" max="65535" required /></label>
          <label class="network-check"><input v-model="managedInterfaceForm.adminUp" type="checkbox" /><span>Criar/manter interface ativa</span></label>
        </div>
        <div v-if="formError" class="network-form-error">{{ formError }}</div>
        <div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Validando e aplicando…' : managedInterfaceForm.editing ? 'Salvar alterações' : 'Criar interface' }}</button></div>
      </form>

      <form v-else-if="modal === 'gateway'" class="network-modal network-modal-wide" @submit.prevent="submitGateway">
        <div class="network-modal-title">{{ gatewayForm.id ? 'Configurar gateway' : 'Novo gateway' }}</div>
        <p v-if="overview.mode === 'gateway'">O gateway representa uma saída upstream, normalmente ligada a uma WAN. A menor métrica será preferida quando houver mais de um caminho da mesma família.</p>
        <p v-else>No modo Host, este gateway será adicional às rotas do sistema. DHCP, NetworkManager e systemd-networkd não serão sobrescritos.</p>
        <div class="network-form-grid network-form-two">
          <label class="network-field"><span>Nome</span><input ref="primaryModalInput" v-model="gatewayForm.name" type="text" placeholder="Ex.: WAN principal" minlength="2" maxlength="64" required /></label>
          <label class="network-field"><span>Família</span><UiSelect :model-value="gatewayForm.family" :options="familyOptions.filter(item => item.value !== 'all')" @update:model-value="updateGatewayFamily" /></label>
          <label class="network-field"><span>Interface de saída</span><UiSelect :model-value="gatewayForm.interface" :options="gatewayInterfaceOptions" @update:model-value="updateGatewayInterface" /><small v-if="overview.mode === 'gateway'">Interfaces classificadas como WAN aparecem primeiro.</small></label>
          <label class="network-field"><span>Endereço do gateway</span><input v-model="gatewayForm.address" type="text" :placeholder="gatewayForm.family === 'ipv4' ? '192.168.1.1' : 'fe80::1'" required /><small>Precisa estar em uma rede diretamente conectada à interface.</small></label>
          <label class="network-field"><span>Métrica / prioridade</span><input v-model.number="gatewayForm.metric" type="number" min="1" max="65535" required /><small>Menor valor significa maior preferência.</small></label>
          <label class="network-field"><span>Descrição</span><input v-model="gatewayForm.description" type="text" maxlength="160" placeholder="Ex.: Link principal do provedor" /></label>
          <label class="network-check network-check-span"><input v-model="gatewayForm.enabled" type="checkbox" /><span>Aplicar rota padrão para este gateway</span></label>
          <div class="network-alert network-alert-info network-inline-note"><span>O estado “Pronto” confirma interface ativa e rota instalada no kernel. A vizinhança ARP/NDP é evidência adicional; não equivale a um teste completo da Internet.</span></div>
        </div>
        <div v-if="formError" class="network-form-error">{{ formError }}</div>
        <div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Validando e aplicando…' : gatewayForm.id ? 'Salvar gateway' : 'Criar gateway' }}</button></div>
      </form>

      <form v-else-if="modal === 'route'" class="network-modal network-modal-wide" @submit.prevent="submitRoute"><div class="network-modal-title">{{ routeForm.id ? 'Editar rota gerenciada' : 'Nova rota estática' }}</div><p>A rota é validada e instalada na tabela principal com protocolo exclusivo do SECENTRAL. Para uma saída padrão, prefira cadastrar um Gateway; use rotas estáticas para LANs remotas, VPNs, VLANs ou redes internas.</p><div class="network-form-grid network-form-two"><label class="network-field"><span>Família</span><UiSelect :model-value="routeForm.family" :options="familyOptions.filter(item => item.value !== 'all')" @update:model-value="updateRouteFamily" /></label><label class="network-field"><span>Interface de saída</span><UiSelect :model-value="routeForm.interface" :options="interfaceOptions" @update:model-value="updateRouteInterface" /></label><label class="network-field"><span>Destino em CIDR</span><input ref="primaryModalInput" v-model="routeForm.destination" type="text" placeholder="192.168.50.0/24 ou 2001:db8::/48" required /></label><label class="network-field"><span>Próximo salto (opcional)</span><input v-model="routeForm.gateway" type="text" placeholder="192.168.1.2" /><small>Vazio cria uma rota diretamente conectada/on-link.</small></label><label class="network-field"><span>Métrica</span><input v-model.number="routeForm.metric" type="number" min="0" max="65535" required /></label><label class="network-field"><span>Descrição</span><input v-model="routeForm.description" type="text" placeholder="Ex.: Rede da unidade remota" /></label><label class="network-check network-check-span"><input v-model="routeForm.enabled" type="checkbox" /><span>Aplicar esta rota</span></label></div><div v-if="formError" class="network-form-error">{{ formError }}</div><div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Validando e aplicando…' : 'Salvar e aplicar' }}</button></div></form>

      <form v-else-if="modal === 'dhcp'" class="network-modal network-modal-wide" @submit.prevent="submitDHCP">
        <div class="network-modal-title">{{ dhcpForm.id ? 'Editar rede DHCP' : 'Nova rede DHCP' }}</div>
        <p>O dnsmasq atende este pool somente na interface escolhida. Para VLANs, crie e enderece a interface 802.1Q antes de vinculá-la aqui.</p>
        <div class="network-form-grid network-form-two">
          <label class="network-field"><span>Nome da rede</span><input ref="primaryModalInput" v-model="dhcpForm.name" type="text" placeholder="Ex.: VLAN 10 — Usuários" required /></label>
          <label class="network-field"><span>Interface / VLAN</span><UiSelect :model-value="dhcpForm.interface" :options="dhcpInterfaceOptions" :disabled="Boolean(dhcpForm.id)" @update:model-value="updateDHCPInterface" /><small>Redes internas e interfaces lógicas gerenciadas podem ter pool mesmo sem uma categoria de proteção.</small></label>
          <label class="network-check network-check-span"><input v-model="dhcpForm.enabled" type="checkbox" /><span>Habilitar este pool quando o servidor global estiver ativo</span></label>
          <label class="network-field"><span>Gateway IPv4 anunciado</span><input v-model="dhcpForm.gateway" type="text" placeholder="192.168.10.1" required /></label>
          <label class="network-field"><span>Máscara</span><input v-model="dhcpForm.netmask" type="text" placeholder="255.255.255.0" required /></label>
          <label class="network-field"><span>Início do pool IPv4</span><input v-model="dhcpForm.rangeStart" type="text" placeholder="192.168.10.20" required /></label>
          <label class="network-field"><span>Fim do pool IPv4</span><input v-model="dhcpForm.rangeEnd" type="text" placeholder="192.168.10.200" required /></label>
          <label class="network-field"><span>Servidores DNS IPv4</span><input v-model="dhcpForm.dns" type="text" placeholder="192.168.10.1, 1.1.1.1" /><small>Vazio anuncia o gateway/Unbound local.</small></label>
          <label class="network-field"><span>Domínio local</span><input v-model="dhcpForm.domain" type="text" placeholder="usuarios.lan" /></label>
          <label class="network-field"><span>Lease em minutos</span><input v-model.number="dhcpForm.leaseTimeMinutes" type="number" min="5" max="10080" required /></label>
          <label class="network-check"><input v-model="dhcpForm.authoritative" type="checkbox" /><span>Autoritativo nesta rede</span></label>
          <label class="network-field network-check-span"><span>Modo IPv6</span><UiSelect :model-value="dhcpForm.ipv6Mode" :options="ipv6ModeOptions" @update:model-value="updateIPv6Mode" /><small>O prefixo é lido da própria interface; o gateway IPv6 é anunciado por RA.</small></label>
          <template v-if="dhcpForm.ipv6Mode === 'stateful'"><label class="network-field"><span>Início do pool IPv6</span><input v-model="dhcpForm.ipv6RangeStart" type="text" placeholder="::100" required /></label><label class="network-field"><span>Fim do pool IPv6</span><input v-model="dhcpForm.ipv6RangeEnd" type="text" placeholder="::1fff" required /></label></template>
          <template v-if="dhcpForm.ipv6Mode !== 'off'"><label class="network-field"><span>Tamanho do prefixo IPv6</span><input v-model.number="dhcpForm.ipv6PrefixLength" type="number" min="64" max="128" required /></label><label class="network-field"><span>DNS IPv6 (opcional)</span><input v-model="dhcpForm.ipv6DNS" type="text" placeholder="fd00:10::1" /></label></template>
          <div class="network-alert network-alert-info network-inline-note"><span>SLAAC entrega endereços sem lease central. Stateless combina SLAAC com opções DHCPv6. Stateful controla o pool, mas o gateway ainda vem de Router Advertisement.</span></div>
        </div>
        <div v-if="formError" class="network-form-error">{{ formError }}</div><div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Validando…' : 'Salvar rede DHCP' }}</button></div>
      </form>

      <form v-else-if="modal === 'reservation'" class="network-modal network-modal-wide" @submit.prevent="submitReservation">
        <div class="network-modal-title">Nova reserva DHCP</div><p>A reserva fixa o endereço dentro de uma rede já existente. Ela não altera a VLAN do equipamento.</p>
        <div class="network-form-grid network-form-two">
          <label class="network-field network-check-span"><span>Rede / VLAN</span><UiSelect :model-value="reservationForm.scopeID" :options="reservationScopeOptions" @update:model-value="updateReservationScope" /></label>
          <label class="network-field"><span>Nome do dispositivo</span><input ref="primaryModalInput" v-model="reservationForm.hostname" type="text" placeholder="Ex.: camera-portao" /></label>
          <label class="network-field"><span>Tipo</span><UiSelect :model-value="reservationForm.deviceType" :options="deviceTypeOptions" @update:model-value="updateReservationType" /></label>
          <label class="network-field"><span>MAC (DHCPv4)</span><input v-model="reservationForm.mac" type="text" placeholder="52:54:00:11:22:33" required /></label>
          <label class="network-field"><span>Client ID IPv4 (opcional)</span><input v-model="reservationForm.clientID" type="text" placeholder="Identificador enviado pelo cliente" /></label>
          <label class="network-field"><span>IPv4 reservado</span><input v-model="reservationForm.ipv4" type="text" placeholder="192.168.10.50" required /></label>
          <label class="network-field"><span>IPv6 reservado (opcional)</span><input v-model="reservationForm.ipv6" type="text" placeholder="fd00:10::50 ou ::50" /></label>
          <label class="network-field network-check-span"><span>DUID do cliente IPv6</span><input v-model="reservationForm.duid" type="text" placeholder="00:04:aa:bb:cc:dd:…" :required="Boolean(reservationForm.ipv6)" /><small>DHCPv6 identifica o cliente pelo DUID; o MAC sozinho não é confiável para reserva IPv6.</small></label>
          <label class="network-field network-check-span"><span>Observação</span><input v-model="reservationForm.comment" type="text" placeholder="Responsável, localização ou finalidade" /></label>
        </div>
        <div v-if="formError" class="network-form-error">{{ formError }}</div><div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Aplicando…' : 'Criar reserva' }}</button></div>
      </form>

      <form v-else-if="modal === 'device'" class="network-modal" @submit.prevent="submitDevice"><div class="network-modal-title">Identificar dispositivo</div><p>A identificação manual complementa o hostname e a classificação automática, sem alterar o equipamento.</p><div class="network-form-grid"><label class="network-field"><span>Nome amigável</span><input ref="primaryModalInput" v-model="deviceForm.name" type="text" placeholder="Ex.: Notebook da recepção" /></label><label class="network-field"><span>Tipo</span><UiSelect :model-value="deviceForm.deviceType" :options="deviceTypeOptions" @update:model-value="updateDeviceType" /></label><div class="network-readonly-facts"><span>MAC</span><code>{{ selectedDevice?.mac }}</code><span>Fabricante</span><strong>{{ selectedDevice?.vendor }}</strong></div></div><div v-if="formError" class="network-form-error">{{ formError }}</div><div class="network-modal-footer"><button type="button" class="btn btn-ghost" :disabled="busy" @click="closeModal">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? 'Salvando…' : 'Salvar identificação' }}</button></div></form>
    </div>

    <div :class="['toast','network-toast',toastTone,{ show: toastVisible }]" role="status" aria-live="polite">{{ toastMessage }}</div>
    <UiConfirmDialog id="network-confirm-dialog" :open="confirmOpen" :title="confirmTitle" :message="confirmMessage" :confirm-label="confirmLabel" :cancel-label="cancelLabel" :tone="confirmTone" @confirm="acceptConfirmation" @cancel="cancelConfirmation" />
  </div>
</template>
