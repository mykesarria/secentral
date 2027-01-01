import {
  computed,
  nextTick,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
} from 'vue'
import { useConfirmDialog } from '@/shared/ui/useConfirmDialog'
import {
  deleteGateway,
  deleteManagedInterface,
  deleteReservation,
  deleteRoute,
  fetchManagementAccess,
  fetchNetworkOverview,
  forgetDevice,
  saveDHCP,
  saveGateway,
  saveManagementAccess,
  saveManagedInterface,
  saveReservation,
  saveRoute,
  updateDevice,
  updateInterface,
} from './network.api'
import type {
  DHCPConfig,
  DHCPForm,
  DHCPScope,
  GatewayForm,
  InterfaceForm,
  KernelRoute,
  ManagedRoute,
  ManagedInterfaceForm,
  NetworkDevice,
  NetworkOverview,
  NetworkTab,
  ReservationForm,
  RouteForm,
} from './types'

type ToastTone = 'ok' | 'warn'

export interface RouteRow extends KernelRoute {
  configID?: string
  gatewayID?: string
  gatewayName?: string
  description?: string
  configuredEnabled?: boolean
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

function blankOverview(): NetworkOverview {
  return {
    mode: 'host',
    observed_at: '',
    interfaces: [],
    interface_profiles: {},
    kernel_routes: [],
    managed_routes: [],
    managed_gateways: [],
    gateway_status: [],
    configured_vlans: [],
    configured_links: [],
    dhcp: {
      service_status: 'unknown',
      config: {
        enabled: false,
        scopes: [],
        interface: '',
        range_start: '',
        range_end: '',
        netmask: '255.255.255.0',
        gateway: '',
        dns: [],
        domain: 'lan',
        lease_time_minutes: 720,
        authoritative: true,
        reservations: [],
      },
    },
    devices: [],
    device_stats: {
      total: 0,
      online: 0,
      ipv4: 0,
      ipv6: 0,
      identified: 0,
      low_confidence: 0,
    },
  }
}

export function useNetwork() {
  const pageRoot = ref<HTMLElement | null>(null)
  const primaryModalInput = ref<HTMLInputElement | null>(null)
  const overview = ref<NetworkOverview>(blankOverview())
  const activeTab = ref<NetworkTab>('interfaces')
  const loading = ref(false)
  const loaded = ref(false)
  const loadError = ref('')
  const busy = ref(false)
  const formError = ref('')
  const modal = ref<'' | 'interface' | 'managed-interface' | 'gateway' | 'route' | 'dhcp' | 'reservation' | 'device'>('')
  const interfaceSearch = ref('')
  const managementAccess = ref<'lan' | 'wan-lan'>('lan')
  const routeSearch = ref('')
  const routeFamily = ref('all')
  const routeOrigin = ref('main')
  const deviceSearch = ref('')
  const deviceStatus = ref('online')
  const deviceSource = ref('all')
  const deviceLimit = ref(20)
  const devicePage = ref(1)
  const selectedDevice = ref<NetworkDevice | null>(null)

  const interfaceForm = reactive<InterfaceForm>({
    name: '', displayName: '', role: 'unassigned', adminUp: true, mtu: 1500,
    addressMode: 'system', ipv4: '', ipv6: '',
  })
  const managedInterfaceForm = reactive<ManagedInterfaceForm>({
    editing: false, name: '', kind: 'bridge', parent: '', vlanID: 10,
    members: [], mtu: 1500, ipv4: '', ipv6: '', adminUp: true,
    role: 'unassigned', displayName: '',
  })
  const routeForm = reactive<RouteForm>({
    id: '', family: 'ipv4', destination: '', gateway: '', interface: '',
    metric: 100, enabled: true, description: '',
  })
  const gatewayForm = reactive<GatewayForm>({
    id: '', name: '', family: 'ipv4', address: '', interface: '',
    metric: 10, enabled: true, description: '',
  })
  const dhcpForm = reactive<DHCPForm>({
    id: '', name: '', enabled: true, interface: '', rangeStart: '', rangeEnd: '',
    netmask: '255.255.255.0', gateway: '', dns: '', domain: 'lan',
    leaseTimeMinutes: 720, authoritative: true, ipv6Mode: 'off',
    ipv6RangeStart: '::100', ipv6RangeEnd: '::1fff', ipv6PrefixLength: 64, ipv6DNS: '',
  })
  const reservationForm = reactive<ReservationForm>({
    scopeID: '', hostname: '', mac: '', clientID: '', ipv4: '', duid: '', ipv6: '',
    deviceType: 'generic', comment: '',
  })
  const deviceForm = reactive({ name: '', deviceType: 'generic' })

  const toastVisible = ref(false)
  const toastMessage = ref('')
  const toastTone = ref<ToastTone>('ok')
  const confirm = useConfirmDialog()
  let activityObserver: MutationObserver | undefined
  let refreshTimer: number | undefined
  let toastTimer: number | undefined
  let generation = 0

  const physicalInterfaces = computed(() =>
    overview.value.interfaces.filter((item) => item.name !== 'lo' &&
      !['vlan', 'bridge', 'dummy'].includes(item.kind)),
  )
  const bridgeMemberInterfaces = computed(() =>
    overview.value.interfaces.filter((item) => item.name !== 'lo' && item.kind !== 'bridge'),
  )
  const selectableInterfaces = computed(() =>
    overview.value.interfaces.filter((item) => item.name !== 'lo'),
  )
  const visibleInterfaces = computed(() => {
    const query = interfaceSearch.value.trim().toLocaleLowerCase('pt-BR')
    return [...overview.value.interfaces].sort((left, right) => {
      const order = (item: typeof left) => {
        if (item.name === 'lo') return 90
        const role = overview.value.interface_profiles[item.name]?.role || 'unassigned'
        return ({ wan: 0, host: 1, internal: 2, lan: 2, dmz: 3, guest: 4, iot: 5, unassigned: 8 } as Record<string, number>)[role] ?? 8
      }
      return order(left) - order(right) || left.index - right.index
    }).filter((item) => {
      const profile = overview.value.interface_profiles[item.name]
      return !query || [item.name, item.mac, item.kind, profile?.role, profile?.display_name,
        ...item.ipv4, ...item.ipv6].some((value) => String(value || '').toLocaleLowerCase('pt-BR').includes(query))
    })
  })

  const routeRows = computed<RouteRow[]>(() => {
    const stored = overview.value.managed_routes
    const rows = overview.value.kernel_routes.map((route): RouteRow => {
      const match = route.managed
        ? stored.find((candidate) => sameRoute(route, candidate))
        : undefined
      const gateway = route.managed
        ? overview.value.managed_gateways.find((candidate) => sameGatewayRoute(route, candidate))
        : undefined
      return { ...route, configID: match?.id, description: match?.description,
        configuredEnabled: match?.enabled, gatewayID: gateway?.id,
        gatewayName: gateway?.name }
    })
    for (const route of stored.filter((candidate) =>
      !rows.some((kernel) => kernel.configID === candidate.id))) {
      rows.push({
        id: `pending-${route.id}`, configID: route.id, family: route.family,
        destination: route.destination, gateway: route.gateway,
        interface: route.interface, metric: route.metric, table: 254,
        protocol: 196, protocol_name: 'secentral', managed: true,
        active: false, issues: route.enabled ? ['rota ainda não observada no kernel'] : ['desativada'],
        description: route.description, configuredEnabled: route.enabled,
      })
    }
    return rows
  })

  const visibleRoutes = computed(() => {
    const query = routeSearch.value.trim().toLocaleLowerCase('pt-BR')
    return routeRows.value.filter((route) => {
      if (routeFamily.value !== 'all' && route.family !== routeFamily.value) return false
      if (routeOrigin.value === 'managed' && !route.managed) return false
      if (routeOrigin.value === 'main' && route.table !== 254 && !route.managed) return false
      return !query || [route.destination, route.gateway, route.interface,
        route.protocol_name, route.description].some((value) =>
        String(value || '').toLocaleLowerCase('pt-BR').includes(query))
    })
  })

  const defaultGateways = computed(() => routeRows.value.filter((route) =>
    route.destination === '0.0.0.0/0' || route.destination === '::/0'))
  const routeWarnings = computed(() => routeRows.value.filter((route) => route.issues.length > 0).length)
  const gatewayWarnings = computed(() => overview.value.gateway_status.filter((gateway) =>
    gateway.enabled && gateway.state !== 'ready').length)

  const dhcpNetworks = computed(() => overview.value.dhcp.config.scopes || [])
  const dhcpEnabledNetworks = computed(() => dhcpNetworks.value.filter((scope) => scope.enabled))
  const dhcpTopology = computed(() => selectableInterfaces.value.map((networkInterface) => {
    const scope = dhcpNetworks.value.find((item) => item.interface === networkInterface.name)
    const devices = safeDevices.value.filter((device) => device.interface === networkInterface.name ||
      Boolean(scope && device.scope_id === scope.id))
    const reservations = scope
      ? overview.value.dhcp.config.reservations.filter((item) => item.scope_id === scope.id)
      : []
    return {
      interface: networkInterface, scope, devices: devices.length,
      online: devices.filter((item) => item.online).length,
      ipv6: devices.filter((item) => item.ipv6.length > 0).length,
      reserved: reservations.length,
    }
  }).filter((item) => item.scope || item.devices > 0))

  const safeDevices = computed(() => overview.value.devices.filter(validDisplayDevice))
  const filteredDevices = computed(() => {
    const query = deviceSearch.value.trim().toLocaleLowerCase('pt-BR')
    return safeDevices.value.filter((device) => {
      if (deviceStatus.value === 'online' && !device.online) return false
      if (deviceStatus.value === 'offline' && device.online) return false
      if (deviceSource.value !== 'all' && device.source !== deviceSource.value) return false
      return !query || [device.custom_name, device.hostname, device.ipv4, device.mac,
        device.vendor, device.interface, device.device_type, ...device.ipv6]
        .some((value) => String(value || '').toLocaleLowerCase('pt-BR').includes(query))
    })
  })
  const devicePages = computed(() => Math.max(1, Math.ceil(filteredDevices.value.length / deviceLimit.value)))
  const paginatedDevices = computed(() => {
    const page = Math.min(devicePage.value, devicePages.value)
    const start = (page - 1) * deviceLimit.value
    return filteredDevices.value.slice(start, start + deviceLimit.value)
  })

  function showToast(message: string, tone: ToastTone = 'ok') {
    toastMessage.value = message
    toastTone.value = tone
    toastVisible.value = true
    if (toastTimer) window.clearTimeout(toastTimer)
    toastTimer = window.setTimeout(() => { toastVisible.value = false }, 3600)
  }

  async function loadOverview(silent = false, force = false) {
    if (busy.value && !force) return
    const currentGeneration = ++generation
    if (!silent) loading.value = true
    loadError.value = ''
    try {
      const [payload, access] = await Promise.all([
        fetchNetworkOverview(),
        fetchManagementAccess().catch(() => managementAccess.value),
      ])
      if (generation === currentGeneration) {
        overview.value = payload
        managementAccess.value = access
        loaded.value = true
        if (devicePage.value > devicePages.value) devicePage.value = devicePages.value
      }
    } catch (error) {
      if (generation === currentGeneration) loadError.value = errorMessage(error)
    } finally {
      if (generation === currentGeneration) loading.value = false
    }
  }

  async function focusModal() {
    await nextTick()
    primaryModalInput.value?.focus()
  }

  function openInterface(name: string) {
    const networkInterface = overview.value.interfaces.find((item) => item.name === name)
    if (!networkInterface) return
    const profile = overview.value.interface_profiles[name]
    const addressMode = profile?.address_mode === 'static' ? 'static' : profile?.address_mode === 'none' ? 'none' : 'system'
    Object.assign(interfaceForm, {
      name, displayName: profile?.display_name || '', role: profile?.role || 'unassigned',
      adminUp: networkInterface.admin_up, mtu: networkInterface.mtu, addressMode,
      ipv4: (addressMode === 'static' ? profile?.ipv4 || [] : networkInterface.ipv4).join(', '),
      ipv6: (addressMode === 'static' ? profile?.ipv6 || [] : networkInterface.ipv6
        .filter((address) => !address.toLowerCase().startsWith('fe80:'))).join(', '),
    })
    modal.value = 'interface'; formError.value = ''; void focusModal()
  }

  function openManagedInterface(kind?: 'vlan' | 'bridge' | 'dummy', name?: string) {
    const existing = name
      ? overview.value.configured_links.find((item) => item.name === name)
      : undefined
    const selectedKind = existing?.kind || kind || (overview.value.mode === 'host' ? 'bridge' : 'vlan')
	const primaryRole = overview.value.mode === 'gateway' ? 'internal' : 'host'
	// Gateway logical links are internal by default. Security roles are reusable
	// classifications, not unique topology slots; only Host and WAN remain
	// singular while multi-WAN is outside the current release.
	const defaultRole = selectedKind === 'dummy' ? 'unassigned' : primaryRole
	const parent = existing?.parent || physicalInterfaces.value[0]?.name || ''
	const vlanID = existing?.vlan_id || 10
    Object.assign(managedInterfaceForm, {
      editing: Boolean(existing),
      name: existing?.name || (selectedKind === 'vlan' && parent ? `${parent}.${vlanID}` : ''),
      kind: selectedKind,
      parent,
      vlanID,
      members: [...(existing?.members || [])],
      mtu: existing?.mtu || physicalInterfaces.value[0]?.mtu || 1500,
      ipv4: (existing?.ipv4 || []).join(', '),
      ipv6: (existing?.ipv6 || []).join(', '),
      adminUp: existing?.admin_up ?? true,
      role: existing?.role || defaultRole,
      displayName: existing?.display_name || '',
    })
    modal.value = 'managed-interface'; formError.value = ''; void focusModal()
  }

  function openRoute(route?: RouteRow) {
    const stored = route?.configID
      ? overview.value.managed_routes.find((candidate) => candidate.id === route.configID)
      : undefined
    Object.assign(routeForm, stored ? { ...stored } : {
      id: '', family: 'ipv4', destination: '', gateway: '',
      interface: selectableInterfaces.value[0]?.name || '', metric: 100,
      enabled: true, description: '',
    })
    modal.value = 'route'; formError.value = ''; void focusModal()
  }

  function openGateway(id?: string) {
    const existing = id
      ? overview.value.managed_gateways.find((gateway) => gateway.id === id)
      : undefined
    const preferredInterface = selectableInterfaces.value.find((item) =>
      overview.value.mode === 'gateway'
        ? overview.value.interface_profiles[item.name]?.role === 'wan'
        : item.default_ipv4 || item.default_ipv6)
      || selectableInterfaces.value[0]
    Object.assign(gatewayForm, existing ? { ...existing } : {
      id: '', name: overview.value.mode === 'gateway' ? 'WAN principal' : 'Gateway alternativo',
      family: 'ipv4', address: '', interface: preferredInterface?.name || '',
      metric: overview.value.mode === 'gateway' ? 10 : 200, enabled: true,
      description: '',
    })
    modal.value = 'gateway'; formError.value = ''; void focusModal()
  }

  function openDHCP(scopeID?: string) {
    const scope = dhcpNetworks.value.find((item) => item.id === scopeID)
    const preferred = scope?.interface || selectableInterfaces.value.find((item) => {
      const role = overview.value.interface_profiles[item.name]?.role || 'unassigned'
      const managedLogical = overview.value.configured_links.some((link) => link.name === item.name)
      return (['internal', 'lan', 'dmz', 'guest', 'iot'].includes(role) ||
        (role === 'unassigned' && managedLogical)) &&
        !dhcpNetworks.value.some((candidate) => candidate.interface === item.name)
    })?.name || ''
    const defaults = dhcpInterfaceDefaults(preferred, overview.value)
    Object.assign(dhcpForm, scope ? {
      id: scope.id, name: scope.name, enabled: scope.enabled, interface: scope.interface,
      rangeStart: scope.range_start, rangeEnd: scope.range_end, netmask: scope.netmask,
		gateway: scope.gateway, dns: (scope.dns || []).join(', '), domain: scope.domain,
      leaseTimeMinutes: scope.lease_time_minutes, authoritative: scope.authoritative,
      ipv6Mode: scope.ipv6_mode || 'off', ipv6RangeStart: scope.ipv6_range_start || '::100',
      ipv6RangeEnd: scope.ipv6_range_end || '::1fff', ipv6PrefixLength: scope.ipv6_prefix_length || 64,
		ipv6DNS: (scope.ipv6_dns || []).join(', '),
    } : {
      id: '', name: preferred ? `Rede ${preferred}` : '', enabled: true, interface: preferred,
      rangeStart: defaults.rangeStart, rangeEnd: defaults.rangeEnd,
      netmask: defaults.netmask, gateway: defaults.gateway, dns: '', domain: 'lan',
      leaseTimeMinutes: 720, authoritative: true, ipv6Mode: 'off',
      ipv6RangeStart: '::100', ipv6RangeEnd: '::1fff', ipv6PrefixLength: 64, ipv6DNS: '',
    })
    modal.value = 'dhcp'; formError.value = ''; void focusModal()
  }

  function openReservation(device?: NetworkDevice) {
    selectedDevice.value = device || null
    const scopeID = device?.scope_id || dhcpNetworks.value.find((scope) =>
      scope.interface === device?.interface)?.id || dhcpEnabledNetworks.value[0]?.id || ''
    Object.assign(reservationForm, {
      scopeID,
      hostname: device?.custom_name || device?.hostname || '', mac: device?.mac || '',
      clientID: '', ipv4: device?.ipv4 || '', duid: '', ipv6: device?.ipv6[0] || '',
      deviceType: device?.device_type || 'generic',
      comment: device ? 'Reserva criada a partir da descoberta de rede' : '',
    })
    modal.value = 'reservation'; formError.value = ''; void focusModal()
  }

  function openDevice(device: NetworkDevice) {
    selectedDevice.value = device
    Object.assign(deviceForm, { name: device.custom_name || device.hostname || '', deviceType: device.device_type || 'generic' })
    modal.value = 'device'; formError.value = ''; void focusModal()
  }

  function closeModal() {
    if (busy.value) return
    modal.value = ''; formError.value = ''; selectedDevice.value = null
  }

  async function runMutation(action: () => Promise<void>, success: string) {
    busy.value = true; formError.value = ''
    try {
      await action(); modal.value = ''; selectedDevice.value = null
      await loadOverview(true, true); showToast(success)
    } catch (error) {
      formError.value = errorMessage(error)
    } finally { busy.value = false }
  }

  function submitInterface() {
    return runMutation(() => updateInterface({ ...interfaceForm }), 'Interface atualizada.')
  }
  async function submitManagedInterface() {
	if (managedInterfaceForm.kind === 'vlan') {
	  if (managedInterfaceForm.name.trim() === managedInterfaceForm.parent.trim()) {
		formError.value = `O nome da VLAN deve ser diferente da interface pai. Use ${managedInterfaceForm.parent}.${managedInterfaceForm.vlanID}.`
		return
	  }
	  if (managedInterfaceForm.vlanID < 1 || managedInterfaceForm.vlanID > 4094) {
		formError.value = 'O ID da VLAN deve ficar entre 1 e 4094.'
		return
	  }
	}
    if (managedInterfaceForm.kind === 'bridge') {
      const routeMembers = bridgeMemberInterfaces.value.filter((item) =>
        managedInterfaceForm.members.includes(item.name) &&
        (item.default_ipv4 || item.default_ipv6),
      )
      if (routeMembers.length && !await confirm.requestConfirmation({
        title: 'Mover interface com gateway para a bridge?',
        message: `${routeMembers.map((item) => item.name).join(', ')} possui rota padrão. ` +
          'Anexá-la à bridge pode interromper esta sessão até que IP e rota estejam configurados na bridge.',
        confirmLabel: 'Aplicar bridge', tone: 'danger',
      })) return
    }
    const success = managedInterfaceForm.editing
      ? 'Interface lógica atualizada.'
      : 'Interface lógica criada e aplicada.'
    return runMutation(() => saveManagedInterface({ ...managedInterfaceForm,
      members: [...managedInterfaceForm.members] }), success)
  }
  function submitRoute() {
    return runMutation(() => saveRoute({ ...routeForm }), 'Rota validada e aplicada.')
  }
  async function submitGateway() {
    const destination = gatewayForm.family === 'ipv4' ? '0.0.0.0/0' : '::/0'
    const otherDefaults = defaultGateways.value.filter((route) =>
      route.destination === destination && route.gatewayID !== gatewayForm.id)
    if (gatewayForm.enabled && otherDefaults.length && !await confirm.requestConfirmation({
      title: 'Aplicar novo gateway padrão?',
      message: `Já existem ${otherDefaults.length} rota(s) padrão ${gatewayForm.family.toUpperCase()}. ` +
        'A menor métrica terá preferência e esta sessão poderá mudar de caminho.',
      confirmLabel: 'Aplicar gateway', tone: 'danger',
    })) return
    const success = gatewayForm.id ? 'Gateway atualizado e validado.' : 'Gateway criado e aplicado.'
    return runMutation(() => saveGateway({ ...gatewayForm }), success)
  }
  function submitDHCP() {
	const subnetError = dhcpIPv4SubnetError(dhcpForm)
	if (subnetError) {
	  formError.value = subnetError
	  return
	}
    const previous = overview.value.dhcp.config
    const scope: DHCPScope = {
      id: dhcpForm.id, name: dhcpForm.name.trim(), enabled: dhcpForm.enabled,
      interface: dhcpForm.interface,
      range_start: dhcpForm.rangeStart.trim(), range_end: dhcpForm.rangeEnd.trim(),
      netmask: dhcpForm.netmask.trim(), gateway: dhcpForm.gateway.trim(),
      dns: dhcpForm.dns.split(',').map((item) => item.trim()).filter(Boolean),
      domain: dhcpForm.domain.trim(), lease_time_minutes: dhcpForm.leaseTimeMinutes,
      authoritative: dhcpForm.authoritative, ipv6_mode: dhcpForm.ipv6Mode,
      ipv6_range_start: dhcpForm.ipv6RangeStart.trim(), ipv6_range_end: dhcpForm.ipv6RangeEnd.trim(),
      ipv6_prefix_length: dhcpForm.ipv6PrefixLength,
      ipv6_dns: dhcpForm.ipv6DNS.split(',').map((item) => item.trim()).filter(Boolean),
    }
    const scopes = dhcpForm.id
      ? previous.scopes.map((item) => item.id === dhcpForm.id ? scope : item)
      : [...previous.scopes, scope]
    const config = compatibleDHCPConfig(previous, scopes, previous.enabled)
    return runMutation(() => saveDHCP(config), previous.enabled ? 'Rede DHCP salva e aplicada.' : 'Rede DHCP salva; o servidor permanece desativado.')
  }
  function submitReservation() {
    return runMutation(async () => { await saveReservation({ ...reservationForm }) }, 'Reserva DHCP criada.')
  }
  function submitDevice() {
    if (!selectedDevice.value) return
    return runMutation(() => updateDevice(selectedDevice.value!.mac, deviceForm.name, deviceForm.deviceType), 'Identificação atualizada.')
  }

  async function removeManagedInterface(name: string, kind: string) {
    const label = kind === 'vlan' ? 'VLAN' : kind === 'bridge' ? 'bridge' : 'interface virtual'
    if (!await confirm.requestConfirmation({ title: `Remover ${label}?`,
      message: `A interface “${name}” e seus endereços gerenciados serão removidos do kernel.`,
      confirmLabel: 'Remover interface', tone: 'danger' })) return
    await simpleMutation(() => deleteManagedInterface(name), 'Interface lógica removida.')
  }
  async function removeRoute(row: RouteRow) {
    if (!row.configID) return
    if (!await confirm.requestConfirmation({ title: 'Excluir rota?', message: `A rota ${row.destination} será removida do kernel e da configuração.`, confirmLabel: 'Excluir rota', tone: 'danger' })) return
    await simpleMutation(() => deleteRoute(row.configID!), 'Rota removida.')
  }
  async function removeGateway(id: string, name: string) {
    if (!await confirm.requestConfirmation({ title: 'Excluir gateway?',
      message: `O gateway “${name}” e sua rota padrão serão removidos. Rotas do DHCP e do sistema serão preservadas.`,
      confirmLabel: 'Excluir gateway', tone: 'danger' })) return
    await simpleMutation(() => deleteGateway(id), 'Gateway removido.')
  }
  async function removeReservation(id: string) {
    if (!await confirm.requestConfirmation({ title: 'Excluir reserva?', message: 'O endereço voltará a fazer parte do pool dinâmico.', confirmLabel: 'Excluir reserva', tone: 'danger' })) return
    await simpleMutation(() => deleteReservation(id), 'Reserva removida.')
  }
  async function toggleDHCPService() {
    const enabled = !overview.value.dhcp.config.enabled
    const action = enabled ? 'Ativar servidor DHCP?' : 'Desativar servidor DHCP?'
    const message = enabled
      ? `O dnsmasq passará a atender ${dhcpEnabledNetworks.value.length} rede(s) interna(s).`
      : 'Novos leases deixarão de ser entregues; a descoberta passiva continuará ativa.'
    if (!await confirm.requestConfirmation({ title: action, message,
      confirmLabel: enabled ? 'Ativar servidor' : 'Desativar servidor', tone: enabled ? 'default' : 'danger' })) return
    await simpleMutation(() => saveDHCP(compatibleDHCPConfig(overview.value.dhcp.config,
      overview.value.dhcp.config.scopes, enabled)), enabled ? 'Servidor DHCP ativado.' : 'Servidor DHCP desativado.')
  }
  async function toggleDHCPScope(scope: DHCPScope) {
    const scopes = dhcpNetworks.value.map((item) => item.id === scope.id
      ? { ...item, enabled: !item.enabled } : item)
    const keepServerEnabled = overview.value.dhcp.config.enabled && scopes.some((item) => item.enabled)
    await simpleMutation(() => saveDHCP(compatibleDHCPConfig(overview.value.dhcp.config,
      scopes, keepServerEnabled)), scope.enabled ? 'Rede DHCP desativada.' : 'Rede DHCP ativada.')
  }
  async function removeDHCPScope(scope: DHCPScope) {
    const reservations = overview.value.dhcp.config.reservations.filter((item) => item.scope_id === scope.id)
    if (reservations.length) {
      showToast(`Remova primeiro ${reservations.length} reserva(s) vinculada(s) a ${scope.name}.`, 'warn')
      return
    }
    if (!await confirm.requestConfirmation({ title: 'Excluir rede DHCP?',
      message: `O pool de “${scope.name}” deixará de atender ${scope.interface}. A interface/VLAN não será removida.`,
      confirmLabel: 'Excluir rede', tone: 'danger' })) return
    const scopes = dhcpNetworks.value.filter((item) => item.id !== scope.id)
    await simpleMutation(() => saveDHCP(compatibleDHCPConfig(overview.value.dhcp.config,
      scopes, overview.value.dhcp.config.enabled && scopes.some((item) => item.enabled))),
    'Rede DHCP removida.')
  }
  async function removeDevice(device: NetworkDevice) {
    if (!await confirm.requestConfirmation({ title: 'Esquecer dispositivo?', message: 'O histórico local será removido. Se o equipamento continuar na rede, será descoberto novamente.', confirmLabel: 'Esquecer', tone: 'danger' })) return
    await simpleMutation(() => forgetDevice(device.mac), 'Dispositivo removido do histórico.')
  }

  async function setManagementAccess(access: 'lan' | 'wan-lan') {
    const previous = managementAccess.value
    managementAccess.value = access
    busy.value = true
    try {
      await saveManagementAccess(access)
      showToast(access === 'wan-lan'
        ? 'Painel liberado nas interfaces WAN e LAN.'
        : 'Painel limitado à interface LAN/de gerenciamento.')
    } catch (error) {
      managementAccess.value = previous
      showToast(errorMessage(error), 'warn')
    } finally {
      busy.value = false
    }
  }

  async function simpleMutation(action: () => Promise<void>, success: string) {
    busy.value = true
    try { await action(); await loadOverview(true, true); showToast(success) }
    catch (error) { showToast(errorMessage(error), 'warn') }
    finally { busy.value = false }
  }

  function syncActivity() {
    const active = pageRoot.value?.classList.contains('active') === true
    if (active) {
      void loadOverview()
      if (!refreshTimer) refreshTimer = window.setInterval(() => void loadOverview(true), 10_000)
    } else {
      if (refreshTimer) window.clearInterval(refreshTimer)
      refreshTimer = undefined
      closeModal()
    }
  }

  onMounted(() => {
    if (pageRoot.value) {
      activityObserver = new MutationObserver(syncActivity)
      activityObserver.observe(pageRoot.value, { attributes: true, attributeFilter: ['class'] })
      syncActivity()
    }
  })
  onBeforeUnmount(() => {
    activityObserver?.disconnect()
    if (refreshTimer) window.clearInterval(refreshTimer)
    if (toastTimer) window.clearTimeout(toastTimer)
  })

  return {
    pageRoot, primaryModalInput, overview, activeTab, loading, loaded, loadError, busy,
    formError, modal, interfaceSearch, managementAccess, routeSearch, routeFamily, routeOrigin,
    deviceSearch, deviceStatus, deviceSource, deviceLimit, devicePage, selectedDevice,
    interfaceForm, managedInterfaceForm, gatewayForm, routeForm, dhcpForm, reservationForm, deviceForm,
    physicalInterfaces, bridgeMemberInterfaces, selectableInterfaces, visibleInterfaces, visibleRoutes,
    defaultGateways, routeWarnings, gatewayWarnings, dhcpNetworks, dhcpEnabledNetworks, dhcpTopology,
    safeDevices, filteredDevices, paginatedDevices, devicePages,
    toastVisible, toastMessage, toastTone, ...confirm,
    loadOverview, openInterface, openManagedInterface, openGateway, openRoute, openDHCP, openReservation,
    openDevice, closeModal, submitInterface, submitManagedInterface, submitGateway, submitRoute, submitDHCP,
    submitReservation, submitDevice, toggleDHCPService, toggleDHCPScope, removeDHCPScope,
    removeManagedInterface, removeGateway, removeRoute, removeReservation, removeDevice,
    setManagementAccess,
  }
}

function compatibleDHCPConfig(previous: DHCPConfig, scopes: DHCPScope[], enabled: boolean): DHCPConfig {
  const first = scopes[0]
  return {
    ...previous, enabled, scopes, interface: first?.interface || '',
    range_start: first?.range_start || '', range_end: first?.range_end || '',
    netmask: first?.netmask || '255.255.255.0', gateway: first?.gateway || '',
    dns: [...(first?.dns || [])], domain: first?.domain || 'lan',
    lease_time_minutes: first?.lease_time_minutes || 720,
    authoritative: first?.authoritative ?? true,
  }
}

function dhcpInterfaceDefaults(name: string, overview: NetworkOverview) {
  const cidr = overview.interfaces.find((item) => item.name === name)?.ipv4[0] || ''
  const [address = '', bitsText = ''] = cidr.split('/')
  const gateway = ipv4Number(address)
  const bits = Number(bitsText)
  if (gateway === null || !Number.isInteger(bits) || bits < 8 || bits > 30) {
    return { gateway: address, rangeStart: '', rangeEnd: '', netmask: '255.255.255.0' }
  }
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  const network = (gateway & mask) >>> 0
  const broadcast = (network | (~mask >>> 0)) >>> 0
  let start = Math.max(network + 1, gateway + 1)
  let end = Math.min(broadcast - 1, start + 180)
  if (start > broadcast - 1) {
    start = network + 1
    end = gateway - 1
  }
  return {
    gateway: address,
    rangeStart: start <= end ? ipv4Text(start) : '',
    rangeEnd: start <= end ? ipv4Text(end) : '',
    netmask: ipv4Text(mask),
  }
}

function ipv4Number(value: string): number | null {
  const parts = value.split('.').map(Number)
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0
}

function ipv4Text(value: number): string {
  const normalized = value >>> 0
  return `${(normalized >>> 24) & 255}.${(normalized >>> 16) & 255}.${(normalized >>> 8) & 255}.${normalized & 255}`
}

function dhcpIPv4SubnetError(form: DHCPForm): string {
  const gateway = ipv4Number(form.gateway.trim())
  const start = ipv4Number(form.rangeStart.trim())
  const end = ipv4Number(form.rangeEnd.trim())
  const mask = ipv4Number(form.netmask.trim())
  if (gateway === null || start === null || end === null || mask === null) {
    return 'Informe gateway, máscara e pool IPv4 válidos.'
  }
  if (((gateway & mask) >>> 0) !== ((start & mask) >>> 0) ||
      ((gateway & mask) >>> 0) !== ((end & mask) >>> 0)) {
    return 'O gateway e os dois limites do pool precisam pertencer à mesma sub-rede.'
  }
  if (start > end) return 'O início do pool não pode ser maior que o fim.'
  if (gateway >= start && gateway <= end) return 'O pool não pode incluir o endereço do gateway.'
  return ''
}

function sameRoute(kernel: KernelRoute, stored: ManagedRoute) {
  return kernel.family === stored.family && kernel.destination === stored.destination &&
    (kernel.gateway || '') === stored.gateway && kernel.interface === stored.interface &&
    kernel.metric === stored.metric
}

function sameGatewayRoute(kernel: KernelRoute, gateway: NetworkOverview['managed_gateways'][number]) {
  const destination = gateway.family === 'ipv4' ? '0.0.0.0/0' : '::/0'
  return kernel.family === gateway.family && kernel.destination === destination &&
    (kernel.gateway || '') === gateway.address && kernel.interface === gateway.interface &&
    kernel.metric === gateway.metric
}

function validDisplayDevice(device: NetworkDevice) {
  const parts = device.mac.split(':')
  if (parts.length !== 6) return false
  const first = Number.parseInt(parts[0] || '', 16)
  if (!Number.isFinite(first) || (first & 1) !== 0) return false
  const addresses = [device.ipv4, ...device.ipv6].filter(Boolean)
  return addresses.length === 0 || addresses.every((address) => {
    const normalized = address.toLowerCase()
    if (normalized.startsWith('ff')) return false
    const firstOctet = Number.parseInt(normalized.split('.')[0] || '', 10)
    return !Number.isFinite(firstOctet) || firstOctet < 224 || firstOctet > 239
  })
}
