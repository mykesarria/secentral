import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  DHCPConfig,
  DHCPReservation,
  InterfaceForm,
  ManagedInterfaceConfig,
  ManagedInterfaceForm,
  GatewayForm,
  ManagedRoute,
  NetworkOverview,
  ReservationForm,
  RouteForm,
  VLANForm,
} from './types'

async function expectOK(response: Response, fallback: string) {
  if (!response.ok) {
    throw new Error(await responseErrorMessage(response, fallback))
  }
  return response
}

export async function fetchNetworkOverview(): Promise<NetworkOverview> {
	const response = await expectOK(
		await apiFetch('/api/network/overview'),
		'Não foi possível ler o estado da rede.',
	)
	const overview = (await response.json()) as NetworkOverview
	const config = overview.dhcp?.config
	if (config) {
		config.dns = Array.isArray(config.dns) ? config.dns : []
		config.reservations = Array.isArray(config.reservations) ? config.reservations : []
		config.scopes = (Array.isArray(config.scopes) ? config.scopes : []).map((scope) => ({
			...scope,
			dns: Array.isArray(scope.dns) ? scope.dns : [],
			ipv6_dns: Array.isArray(scope.ipv6_dns) ? scope.ipv6_dns : [],
		}))
	}
	return overview
}

export async function fetchManagementAccess(): Promise<'lan' | 'wan-lan'> {
  const response = await expectOK(
    await apiFetch('/api/network/management-access'),
    'Não foi possível ler a política de acesso administrativo.',
  )
  const payload = (await response.json()) as { access?: string }
  return payload.access === 'wan-lan' ? 'wan-lan' : 'lan'
}

export async function saveManagementAccess(access: 'lan' | 'wan-lan'): Promise<void> {
  await expectOK(
    await apiFetch('/api/network/management-access', {
      method: 'PUT',
      body: JSON.stringify({ access }),
    }),
    'Não foi possível alterar a política de acesso administrativo.',
  )
}

export async function updateInterface(form: InterfaceForm): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/interfaces/${encodeURIComponent(form.name)}`, {
      method: 'PUT',
      body: JSON.stringify({
        display_name: form.displayName,
        role: form.role,
        admin_up: form.adminUp,
        mtu: form.mtu,
        address_mode: form.addressMode,
        ipv4: addressList(form.ipv4),
        ipv6: addressList(form.ipv6),
      }),
    }),
    'Não foi possível configurar a interface.',
  )
}

export async function createVLAN(form: VLANForm): Promise<void> {
  await expectOK(
    await apiFetch('/api/network/vlans', {
      method: 'POST',
      body: JSON.stringify({
        name: form.name,
        parent: form.parent,
        vlan_id: form.vlanID,
        mtu: form.mtu,
      }),
    }),
    'Não foi possível criar a VLAN.',
  )
}

function addressList(value: string): string[] {
  return value.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean)
}

export async function saveManagedInterface(form: ManagedInterfaceForm): Promise<void> {
  const payload: ManagedInterfaceConfig = {
    name: form.name.trim(),
    kind: form.kind,
    parent: form.parent,
    vlan_id: form.vlanID,
    members: [...form.members],
    mtu: form.mtu,
    ipv4: addressList(form.ipv4),
    ipv6: addressList(form.ipv6),
    admin_up: form.adminUp,
    role: form.role,
    display_name: form.displayName.trim(),
  }
  const path = form.editing
    ? `/api/network/interfaces/managed/${encodeURIComponent(payload.name)}`
    : '/api/network/interfaces'
  await expectOK(
    await apiFetch(path, {
      method: form.editing ? 'PUT' : 'POST',
      body: JSON.stringify(payload),
    }),
    'Não foi possível salvar a interface lógica.',
  )
}

export async function deleteManagedInterface(name: string): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/interfaces/managed/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),
    'Não foi possível remover a interface lógica.',
  )
}

export async function deleteVLAN(name: string): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/vlans/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),
    'Não foi possível remover a VLAN.',
  )
}

function routePayload(form: RouteForm): ManagedRoute {
  return {
    id: form.id,
    family: form.family,
    destination: form.destination.trim(),
    gateway: form.gateway.trim(),
    interface: form.interface,
    metric: form.metric,
    enabled: form.enabled,
    description: form.description.trim(),
  }
}

export async function saveRoute(form: RouteForm): Promise<void> {
  const editing = Boolean(form.id)
  const path = editing
    ? `/api/network/routes/${encodeURIComponent(form.id)}`
    : '/api/network/routes'
  await expectOK(
    await apiFetch(path, {
      method: editing ? 'PUT' : 'POST',
      body: JSON.stringify(routePayload(form)),
    }),
    'Não foi possível salvar e aplicar a rota.',
  )
}

export async function deleteRoute(id: string): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/routes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
    'Não foi possível excluir a rota.',
  )
}

export async function saveGateway(form: GatewayForm): Promise<void> {
  const payload = {
    id: form.id,
    name: form.name.trim(),
    family: form.family,
    address: form.address.trim(),
    interface: form.interface,
    metric: form.metric,
    enabled: form.enabled,
    description: form.description.trim(),
  }
  const editing = Boolean(form.id)
  const path = editing
    ? `/api/network/gateways/${encodeURIComponent(form.id)}`
    : '/api/network/gateways'
  await expectOK(
    await apiFetch(path, {
      method: editing ? 'PUT' : 'POST',
      body: JSON.stringify(payload),
    }),
    'Não foi possível salvar e aplicar o gateway.',
  )
}

export async function deleteGateway(id: string): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/gateways/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
    'Não foi possível excluir o gateway.',
  )
}

export async function saveDHCP(config: DHCPConfig): Promise<void> {
  await expectOK(
    await apiFetch('/api/network/dhcp', {
      method: 'PUT',
      body: JSON.stringify(config),
    }),
    'Não foi possível validar e aplicar o servidor DHCP.',
  )
}

export async function saveReservation(
  form: ReservationForm,
): Promise<DHCPReservation | undefined> {
  const response = await expectOK(
    await apiFetch('/api/network/dhcp/reservations', {
      method: 'POST',
      body: JSON.stringify({
        scope_id: form.scopeID,
        hostname: form.hostname.trim(),
        mac: form.mac.trim(),
        client_id: form.clientID.trim(),
        ipv4: form.ipv4.trim(),
        duid: form.duid.trim(),
        ipv6: form.ipv6.trim(),
        device_type: form.deviceType,
        comment: form.comment.trim(),
      }),
    }),
    'Não foi possível criar a reserva DHCP.',
  )
  const payload = (await response.json()) as {
    reservation?: DHCPReservation
  }
  return payload.reservation
}

export async function deleteReservation(id: string): Promise<void> {
  await expectOK(
    await apiFetch(
      `/api/network/dhcp/reservations/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    ),
    'Não foi possível excluir a reserva DHCP.',
  )
}

export async function updateDevice(
  mac: string,
  name: string,
  deviceType: string,
): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/devices/${encodeURIComponent(mac)}`, {
      method: 'PUT',
      body: JSON.stringify({ name, device_type: deviceType }),
    }),
    'Não foi possível atualizar a identificação do dispositivo.',
  )
}

export async function forgetDevice(mac: string): Promise<void> {
  await expectOK(
    await apiFetch(`/api/network/devices/${encodeURIComponent(mac)}`, {
      method: 'DELETE',
    }),
    'Não foi possível esquecer o dispositivo.',
  )
}
